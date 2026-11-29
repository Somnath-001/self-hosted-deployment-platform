"""Old image cleanup tests.

Every repository build creates a uniquely tagged image (D1), so without
cleanup images pile up forever.
"""

import json
from pathlib import Path

import docker
import pytest

import main

REPO = "https://github.com/example/shop.git"


def deploy(app="shop", user="alice"):
    return main.deploy_repository_sync({"repository": REPO, "application": app}, user)


def app_images(engine, app):
    return sorted(
        ref for ref, image_id in engine.images.items()
        if engine.image_meta[image_id]["labels"].get("deployhub.application") == app
    )


def test_builds_are_labelled_with_app_and_owner(engine, fake_repo_commands):
    assert deploy()["status"] == "success"
    image_id = engine.images[fake_repo_commands["builds"][0]]
    assert engine.image_meta[image_id]["labels"] == {
        "deployhub.application": "shop", "deployhub.owner": "alice"}


def test_keeps_newest_three_builds(engine, fake_repo_commands):
    for _ in range(5):
        assert deploy()["status"] == "success"

    builds = fake_repo_commands["builds"]
    assert app_images(engine, "shop") == sorted(builds[-3:])
    assert engine.containers["shop"].image_ref == builds[-1]


def test_keep_count_is_configurable(engine, fake_repo_commands, monkeypatch):
    monkeypatch.setenv("DEPLOYHUB_KEEP_IMAGES", "1")
    for _ in range(3):
        deploy()
    assert app_images(engine, "shop") == [fake_repo_commands["builds"][-1]]


@pytest.mark.parametrize("value", ["0", "-2", "abc"])
def test_keep_count_has_safe_floor(monkeypatch, value):
    monkeypatch.setenv("DEPLOYHUB_KEEP_IMAGES", value)
    assert main.keep_images_per_application() >= 1


def test_never_touches_other_or_unlabelled_images(engine, fake_repo_commands):
    engine.add_image("python-test-app:1.0")                       # no label
    engine.add_image("deployhub/shop:latest")                     # pre-label build
    engine.add_image("deployhub/shop:other", {"deployhub.application": "Shop"})  # same repo, other app
    for _ in range(5):
        deploy()

    assert "python-test-app:1.0" in engine.images
    assert "deployhub/shop:latest" in engine.images
    assert "deployhub/shop:other" in engine.images


def test_keeps_images_in_use_or_desired(engine, fake_repo_commands):
    # An old build still used by a stopped container, and one named in
    # another entry of desired state, survive although they are old.
    deploy()
    used_old = fake_repo_commands["builds"][0]
    engine.start_existing("shop-debug", used_old, 9001).status = "exited"
    deploy()
    desired_old = fake_repo_commands["builds"][1]
    state = json.loads(Path("desired_state.json").read_text())
    state["users"]["bob"] = {"applications": {"pin": {"image": desired_old, "port": 9002}}}
    Path("desired_state.json").write_text(json.dumps(state))

    for _ in range(4):
        deploy()

    remaining = app_images(engine, "shop")
    assert used_old in remaining and desired_old in remaining
    assert len(remaining) == 3 + 2


def test_failed_candidate_still_cleans_up_and_keeps_running_release(engine, fake_repo_commands):
    for _ in range(3):
        deploy()
    running = engine.containers["shop"].image_ref
    engine.health_policy = lambda c: c.image_ref == running

    for _ in range(3):
        assert deploy()["status"] == "failed"

    remaining = app_images(engine, "shop")
    assert running in remaining
    assert len(remaining) == 3 + 1  # three newest (failed) builds + the running one
    assert engine.containers["shop"].image_ref == running


def test_cleanup_problem_never_fails_a_deploy(engine, fake_repo_commands, monkeypatch):
    def broken(**kwargs):
        raise docker.errors.APIError("daemon hiccup")
    monkeypatch.setattr(engine.images_api, "list", broken)

    assert deploy()["status"] == "success"
    logs = json.loads(Path("deployment_logs.json").read_text())["logs"]
    assert any(log["event"] == "image_cleanup" and log["status"] == "failed" for log in logs)


def test_cleanup_is_logged(engine, fake_repo_commands):
    for _ in range(4):
        deploy()
    logs = json.loads(Path("deployment_logs.json").read_text())["logs"]
    cleanup = [log for log in logs if log["event"] == "image_cleanup"]
    assert cleanup and fake_repo_commands["builds"][0] in cleanup[0]["message"]
    assert cleanup[0]["user_id"] == "alice"


# ---------------------------------------------------------------------------
# Delete
# ---------------------------------------------------------------------------

def test_delete_removes_app_images_and_baseline(engine, fake_repo_commands):
    for _ in range(2):
        deploy()
    deploy(app="blog")
    baseline = Path("api_contracts/shop")
    baseline.mkdir(parents=True)
    (baseline / "previous.json").write_text("{}")

    result = main.delete_application("shop", current_user="alice")

    assert result["status"] == "deleted"
    assert len(result["removed_images"]) == 2
    assert app_images(engine, "shop") == []
    assert len(app_images(engine, "blog")) == 1
    assert not baseline.exists()
    assert "shop" not in engine.containers


def test_delete_waits_for_running_deployment(engine, fake_repo_commands):
    deploy()
    assert main.reserve_application_name("shop")
    try:
        result = main.delete_application("shop", current_user="alice")
    finally:
        main.release_application_name("shop")

    assert result["status"] == "error"
    assert "in progress" in result["message"]
    assert "shop" in engine.containers


def test_delete_other_users_app_is_refused(engine, fake_repo_commands):
    deploy()
    result = main.delete_application("shop", current_user="mallory")
    assert result["status"] == "error"
    assert app_images(engine, "shop")
    assert "shop" not in main.DEPLOYMENTS_IN_PROGRESS
