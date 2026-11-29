"""Regression tests for the four important findings of the PR #1 review."""

import asyncio
import hashlib
import json
import threading
from pathlib import Path

import pytest
from starlette.requests import Request

import main

REPO = "https://github.com/example/app.git"


def state():
    return json.loads(Path("desired_state.json").read_text())


def write_state(data):
    Path("desired_state.json").write_text(json.dumps(data))


# ---------------------------------------------------------------------------
# 1. Container lookups must not resolve ID prefixes
# ---------------------------------------------------------------------------

def test_fake_engine_resolves_id_prefixes_like_docker(engine):
    other = engine.start_existing("minikube", "kicbase:1", 32768)
    assert engine.containers_api.get(other.id[:4]) is other
    assert main.find_container_by_name(other.id[:4]) is None


def test_deploy_named_like_an_id_prefix_leaves_that_container_alone(engine, fake_repo_commands):
    other = engine.start_existing("minikube", "kicbase:1", 32768)
    app = other.id[:4]
    assert main.validate_application_name(app) is None  # a legal app name

    result = main.deploy_repository_sync({"repository": REPO, "application": app}, "alice")

    assert result["status"] == "success", result
    assert engine.containers["minikube"] is other
    assert other.status == "running"
    assert ("stop", "minikube", "kicbase:1") not in engine.events
    assert engine.containers[app].image_ref.startswith(f"deployhub/{app}:")


@pytest.mark.parametrize("route", ["stop_application", "start_application", "restart_application"])
def test_lifecycle_routes_do_not_touch_id_prefix_match(engine, route):
    other = engine.start_existing("minikube", "kicbase:1", 32768)
    app = other.id[:4]
    engine.add_image("own:1")
    write_state({"users": {"alice": {"applications": {app: {"image": "own:1", "port": 8000}}}}})

    getattr(main, route)(app, current_user="alice")

    assert engine.containers["minikube"] is other
    assert other.status == "running"
    assert not any(event[1] == "minikube" for event in engine.events)


def test_delete_and_admin_stop_do_not_touch_id_prefix_match(engine):
    other = engine.start_existing("minikube", "kicbase:1", 32768)
    app = other.id[:4]
    write_state({"users": {"alice": {"applications": {app: {"image": "own:1", "port": 8000}}}}})

    with pytest.raises(main.HTTPException):
        main.admin_stop_application(app, admin_user="root")  # 404: no such container
    assert main.delete_application(app, current_user="alice")["status"] == "deleted"

    assert engine.containers["minikube"] is other and other.status == "running"


# ---------------------------------------------------------------------------
# 2. Reconcile loop acts on current state, and lifecycle routes reserve
# ---------------------------------------------------------------------------

@pytest.fixture
def two_apps(engine):
    main.RECONCILE_BACKOFF.clear()
    engine.add_image("a:1")
    engine.add_image("b:1")
    write_state({"users": {"alice": {"applications": {
        "a": {"image": "a:1", "port": 8000, "desired_status": "running"},
        "b": {"image": "b:1", "port": 8001, "desired_status": "running"},
    }}}})
    yield engine
    main.RECONCILE_BACKOFF.clear()


def during_first_reconcile(monkeypatch, action):
    real = main.reconcile_application

    def wrapped(user_id, application, config):
        if application == "a":
            action()
        return real(user_id, application, config)

    monkeypatch.setattr(main, "reconcile_application", wrapped)


def test_loop_does_not_revive_app_deleted_during_pass(two_apps, monkeypatch):
    def delete_b():
        data = state()
        del data["users"]["alice"]["applications"]["b"]
        write_state(data)

    during_first_reconcile(monkeypatch, delete_b)
    results = {r["application"]: r for r in main.reconcile_all_once(now=1000)}

    assert results["b"]["status"] == "skipped"
    assert "b" not in two_apps.containers


def test_loop_does_not_restart_app_stopped_during_pass(two_apps, monkeypatch):
    b = two_apps.start_existing("b", "b:1", 8001)

    def stop_b():
        main.set_desired_status("alice", "b", "stopped")
        b.status = "exited"

    during_first_reconcile(monkeypatch, stop_b)
    main.reconcile_all_once(now=1000)

    assert two_apps.containers["b"] is b and b.status == "exited"


@pytest.mark.parametrize("route", ["stop_application", "start_application", "restart_application"])
def test_lifecycle_routes_wait_for_running_operation(engine, route):
    container = engine.start_existing("shop", "shop:1", 8000)
    write_state({"users": {"alice": {"applications": {"shop": {"image": "shop:1", "port": 8000}}}}})
    assert main.reserve_application_name("shop")
    try:
        result = getattr(main, route)("shop", current_user="alice")
    finally:
        main.release_application_name("shop")

    assert result["status"] == "error" and "in progress" in result["message"]
    assert engine.containers["shop"] is container and container.status == "running"
    assert "shop" not in main.DEPLOYMENTS_IN_PROGRESS


def test_admin_stop_waits_for_running_operation(engine):
    write_state({"users": {"alice": {"applications": {"shop": {"image": "shop:1"}}}}})
    engine.start_existing("shop", "shop:1", 8000)
    assert main.reserve_application_name("shop")
    try:
        with pytest.raises(main.HTTPException) as error:
            main.admin_stop_application("shop", admin_user="root")
    finally:
        main.release_application_name("shop")
    assert error.value.status_code == 409


def test_lifecycle_routes_release_reservation(engine):
    write_state({"users": {"alice": {"applications": {"shop": {"image": "shop:1", "port": 8000}}}}})
    engine.start_existing("shop", "shop:1", 8000)
    for route in ("stop_application", "start_application", "restart_application"):
        getattr(main, route)("shop", current_user="alice")
    assert main.DEPLOYMENTS_IN_PROGRESS == set()


# ---------------------------------------------------------------------------
# 3. users.json updates survive concurrent changes
# ---------------------------------------------------------------------------

@pytest.fixture
def users_env(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(main, "SCRYPT_N", 2 ** 10)
    monkeypatch.setattr(main, "SCRYPT_P", 1)
    main.LOGIN_FAILURES.clear()
    yield
    main.LOGIN_FAILURES.clear()


def users():
    return json.loads(Path("users.json").read_text())["users"]


def post(route, body):
    raw = json.dumps(body).encode()
    scope = {"type": "http", "method": "POST", "path": "/",
             "headers": [(b"content-type", b"application/json")], "client": ("10.0.0.1", 1)}
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": raw, "more_body": False}

    return asyncio.run(route(Request(scope, receive)))


def while_hashing(monkeypatch, action):
    """Run action() while the request is computing a password hash, i.e.
    after it has read users.json and before it writes."""
    real = main.hash_password

    def slow_hash(password):
        action()
        return real(password)

    monkeypatch.setattr(main, "hash_password", slow_hash)


def add_user_directly(name):
    data = json.loads(Path("users.json").read_text())
    data["users"][name] = {"user_id": name, "username": name, "password_hash": "x", "role": "user"}
    Path("users.json").write_text(json.dumps(data))


def test_register_keeps_account_created_meanwhile(users_env, monkeypatch):
    Path("users.json").write_text(json.dumps({"users": {}}))
    while_hashing(monkeypatch, lambda: add_user_directly("bob"))

    assert post(main.register, {"username": "amy", "password": "pw-amy-123"})["status"] == "success"
    assert set(users()) == {"amy", "bob"}


def test_same_username_registered_meanwhile_is_rejected(users_env, monkeypatch):
    Path("users.json").write_text(json.dumps({"users": {}}))
    while_hashing(monkeypatch, lambda: add_user_directly("amy"))

    result = post(main.register, {"username": "amy", "password": "pw-amy-123"})

    assert result["message"] == "User already exists"
    assert users()["amy"]["password_hash"] == "x"


def test_login_rehash_keeps_account_created_meanwhile(users_env, monkeypatch):
    legacy = hashlib.sha256(b"legacy-pass").hexdigest()
    Path("users.json").write_text(json.dumps({"users": {
        "old": {"user_id": "old", "username": "old", "password_hash": legacy, "role": "admin"}}}))
    while_hashing(monkeypatch, lambda: add_user_directly("bob"))

    assert post(main.login, {"username": "old", "password": "legacy-pass"})["status"] == "success"
    assert set(users()) == {"old", "bob"}
    assert users()["old"]["password_hash"].startswith("scrypt$")
    assert users()["old"]["role"] == "admin"


def test_login_rehash_does_not_overwrite_a_changed_password(users_env, monkeypatch):
    legacy = hashlib.sha256(b"legacy-pass").hexdigest()
    Path("users.json").write_text(json.dumps({"users": {
        "old": {"user_id": "old", "username": "old", "password_hash": legacy}}}))

    def reset_password():
        data = json.loads(Path("users.json").read_text())
        data["users"]["old"]["password_hash"] = "reset-by-admin"
        Path("users.json").write_text(json.dumps(data))

    while_hashing(monkeypatch, reset_password)
    post(main.login, {"username": "old", "password": "legacy-pass"})

    assert users()["old"]["password_hash"] == "reset-by-admin"


# ---------------------------------------------------------------------------
# 4. desired_state.json updates survive concurrent changes
# ---------------------------------------------------------------------------

def test_concurrent_status_updates_are_not_lost(engine):
    apps = [f"app{n}" for n in range(8)]
    write_state({"users": {"alice": {"applications": {
        app: {"image": f"{app}:1", "desired_status": "running"} for app in apps}}}})
    rounds = 25
    start = threading.Barrier(len(apps))

    def toggle(app):
        start.wait()
        for n in range(rounds):
            main.set_desired_status("alice", app, "stopped" if n % 2 == 0 else "running")

    threads = [threading.Thread(target=toggle, args=(app,)) for app in apps]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    final = state()["users"]["alice"]["applications"]
    expected = "stopped" if (rounds - 1) % 2 == 0 else "running"
    assert {app: final[app]["desired_status"] for app in apps} == {app: expected for app in apps}


def test_unknown_app_leaves_file_untouched(engine):
    write_state({"users": {}})
    before = Path("desired_state.json").stat().st_mtime_ns
    assert main.set_desired_status("alice", "ghost", "stopped") is False
    assert Path("desired_state.json").stat().st_mtime_ns == before


def test_deploy_keeps_status_change_made_while_it_ran(engine, fake_repo_commands, monkeypatch):
    write_state({"users": {"bob": {"applications": {"blog": {"image": "blog:1", "desired_status": "running"}}}}})
    real = main.deploy_container

    def deploy_and_meanwhile_stop_blog(*args, **kwargs):
        result = real(*args, **kwargs)
        main.set_desired_status("bob", "blog", "stopped")
        return result

    monkeypatch.setattr(main, "deploy_container", deploy_and_meanwhile_stop_blog)
    assert main.deploy_repository_sync({"repository": REPO, "application": "shop"}, "alice")["status"] == "success"

    data = state()["users"]
    assert data["bob"]["applications"]["blog"]["desired_status"] == "stopped"
    assert "shop" in data["alice"]["applications"]
