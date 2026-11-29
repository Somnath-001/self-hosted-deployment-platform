"""Application name ownership tests (audit issue D4).

Container names are global on the Docker host but applications are
owned per user. Before the fix, deploying an app with another user's
app name (or the name of any container on the host) stopped and
replaced that container.
"""

import json
import threading

import pytest

import main

REPO = "https://github.com/example/shop.git"


def write_state(apps_by_user):
    state = {"users": {
        user: {"applications": {
            app: {"version": "1", "image": image, "port": port}
            for app, (image, port) in apps.items()
        }}
        for user, apps in apps_by_user.items()
    }}
    with open("desired_state.json", "w") as file:
        json.dump(state, file)
    return state


def read_state():
    with open("desired_state.json") as file:
        return json.load(file)


def deploy(user, app):
    return main.deploy_repository_sync(
        {"repository": REPO, "branch": "main", "application": app}, user
    )


def test_cannot_take_over_another_users_app(engine, fake_repo_commands):
    state = write_state({"alice": {"shop": ("shop:v1", 8000)}})
    alice = engine.start_existing("shop", "shop:v1", 8000)

    result = deploy("mallory", "shop")

    assert result["status"] == "error"
    assert "another account" in result["message"]
    assert engine.containers["shop"] is alice and alice.status == "running"
    assert fake_repo_commands["builds"] == []  # rejected before clone/build
    assert read_state() == state


def test_cannot_replace_unmanaged_host_container(engine, fake_repo_commands):
    write_state({})
    other = engine.start_existing("minikube", "kicbase:v1", 32768)

    result = deploy("alice", "minikube")

    assert result["status"] == "error"
    assert "not managed by your account" in result["message"]
    assert engine.containers["minikube"] is other and other.status == "running"
    assert fake_repo_commands["builds"] == []


def test_new_name_is_checked_against_candidate_container_too(engine, fake_repo_commands):
    write_state({})
    engine.start_existing("shop-candidate", "x:1", 49999)

    result = deploy("alice", "shop")

    assert result["status"] == "error"
    assert "shop-candidate" in result["message"]


def test_owner_can_redeploy_own_app(engine, fake_repo_commands):
    write_state({"alice": {"shop": ("shop:v1", 8000)}})
    engine.start_existing("shop", "shop:v1", 8000)

    result = deploy("alice", "shop")

    assert result["status"] == "success", result
    assert read_state()["users"]["alice"]["applications"]["shop"]["image"] != "shop:v1"


def test_new_unused_name_deploys(engine, fake_repo_commands):
    write_state({"bob": {"other": ("other:1", 8001)}})

    result = deploy("alice", "shop")

    assert result["status"] == "success", result
    state = read_state()
    assert "shop" in state["users"]["alice"]["applications"]
    assert state["users"]["bob"]["applications"] == {"other": {"version": "1", "image": "other:1", "port": 8001}}


@pytest.mark.parametrize("name", [
    "../escape",
    "a/b",
    "-leading-dash",
    ".hidden",
    "has space",
    "x" * 64,
    "shop-candidate",
    "",
])
def test_invalid_names_are_rejected(engine, fake_repo_commands, name):
    write_state({})

    result = deploy("alice", name)

    assert result["status"] == "error"
    assert fake_repo_commands["builds"] == []


@pytest.mark.parametrize("name", ["shop", "Shop_2", "api.v2", "a", "x" * 63])
def test_valid_names_pass_validation(name):
    assert main.validate_application_name(name) is None


def test_same_name_cannot_deploy_twice_at_once(engine, fake_repo_commands):
    write_state({})
    assert main.reserve_application_name("shop")
    try:
        result = deploy("alice", "shop")
        assert result["status"] == "error"
        assert "already in progress" in result["message"]
    finally:
        main.release_application_name("shop")

    # Released afterwards, including after failed deploys.
    assert deploy("alice", "shop")["status"] == "success"
    assert deploy("bob", "shop")["status"] == "error"
    assert "shop" not in main.DEPLOYMENTS_IN_PROGRESS


def test_concurrent_claims_of_new_name_only_one_wins(engine, fake_repo_commands, monkeypatch):
    write_state({})
    started = threading.Event()
    proceed = threading.Event()
    real_deploy = main.deploy_reserved_repository

    def slow_deploy(*args):
        started.set()
        proceed.wait(5)
        return real_deploy(*args)

    monkeypatch.setattr(main, "deploy_reserved_repository", slow_deploy)
    results = {}
    first = threading.Thread(target=lambda: results.setdefault("alice", deploy("alice", "shop")))
    first.start()
    assert started.wait(5)

    results["bob"] = deploy("bob", "shop")
    proceed.set()
    first.join(5)

    assert results["alice"]["status"] == "success"
    assert results["bob"]["status"] == "error"
    assert list(read_state()["users"]) == ["alice"]
