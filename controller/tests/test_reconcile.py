"""GitOps reconciliation tests (audit issue C2).

Before the fix, the background loop only read the legacy top-level
"applications" format, so with the user-based desired state it never
did anything; only the manual GET /reconcile/{app} route worked.
"""

import json

import pytest
from fastapi import HTTPException

import main


def write_state(apps):
    """apps: {(user, app): {config}}"""
    users = {}
    for (user, app), config in apps.items():
        users.setdefault(user, {"applications": {}})["applications"][app] = {
            "version": "1", "port": 8000, **config,
        }
    with open("desired_state.json", "w") as file:
        json.dump({"users": users}, file)


def desired(user, app):
    with open("desired_state.json") as file:
        return json.load(file)["users"][user]["applications"][app]


@pytest.fixture(autouse=True)
def clean_backoff():
    main.RECONCILE_BACKOFF.clear()
    yield
    main.RECONCILE_BACKOFF.clear()


def by_app(results):
    return {result["application"]: result for result in results}


# ---------------------------------------------------------------------------
# reconcile_application: one app
# ---------------------------------------------------------------------------

def test_running_desired_image_is_in_sync(engine):
    engine.start_existing("shop", "shop:2", 8000)
    result = main.reconcile_application("alice", "shop", {"image": "shop:2", "port": 8000})
    assert result["status"] == "in_sync"
    assert not any(event[0] == "run" for event in engine.events)


def test_matches_any_tag_of_the_running_image(engine):
    container = engine.start_existing("shop", "shop:2", 8000)
    container.__class__ = type("Multi", (type(container),), {
        "image": property(lambda self: type("I", (), {"tags": ["other:x", "shop:2"], "id": "sha256:1"})())
    })
    result = main.reconcile_application("alice", "shop", {"image": "shop:2", "port": 8000})
    assert result["status"] == "in_sync"


def test_stopped_container_is_redeployed(engine):
    engine.start_existing("shop", "shop:2", 8000).status = "exited"
    result = main.reconcile_application("alice", "shop", {"image": "shop:2", "port": 8000})
    assert result["status"] == "deployed"
    assert engine.containers["shop"].status == "running"


def test_missing_container_is_created(engine):
    engine.add_image("shop:2")
    result = main.reconcile_application("alice", "shop", {"image": "shop:2", "port": 8000})
    assert result["status"] == "deployed"
    assert engine.containers["shop"].image_ref == "shop:2"


def test_wrong_image_is_replaced(engine):
    engine.start_existing("shop", "shop:1", 8000)
    engine.add_image("shop:2")
    result = main.reconcile_application("alice", "shop", {"image": "shop:2", "port": 8000})
    assert result["status"] == "deployed"
    assert result["previous_image"] == "shop:1"
    assert engine.containers["shop"].image_ref == "shop:2"


def test_unhealthy_desired_image_keeps_running_release(engine):
    old = engine.start_existing("shop", "shop:1", 8000)
    engine.add_image("shop:2")
    engine.unhealthy_images.add("shop:2")
    result = main.reconcile_application("alice", "shop", {"image": "shop:2", "port": 8000})
    assert result["status"] == "failed"
    assert engine.containers["shop"] is old and old.status == "running"


def test_desired_stopped_stops_running_container(engine):
    container = engine.start_existing("shop", "shop:1", 8000)
    result = main.reconcile_application(
        "alice", "shop", {"image": "shop:1", "port": 8000, "desired_status": "stopped"}
    )
    assert result["status"] == "stopped"
    assert container.status == "exited"


def test_desired_stopped_and_stopped_is_in_sync(engine):
    engine.start_existing("shop", "shop:1", 8000).status = "exited"
    result = main.reconcile_application(
        "alice", "shop", {"image": "shop:1", "desired_status": "stopped"}
    )
    assert result["status"] == "in_sync"
    assert engine.containers["shop"].status == "exited"


# ---------------------------------------------------------------------------
# reconcile_all_once: the background loop body
# ---------------------------------------------------------------------------

def test_loop_reconciles_user_format_state(engine):
    write_state({
        ("alice", "shop"): {"image": "shop:1", "desired_status": "running"},
        ("bob", "blog"): {"image": "blog:1", "port": 8001, "desired_status": "running"},
    })
    engine.start_existing("shop", "shop:1", 8000).status = "exited"
    engine.add_image("blog:1")

    results = by_app(main.reconcile_all_once(now=1000))

    assert results["shop"]["status"] == "deployed" and results["shop"]["user_id"] == "alice"
    assert results["blog"]["status"] == "deployed" and results["blog"]["user_id"] == "bob"
    assert engine.containers["shop"].status == "running"
    assert engine.containers["blog"].host_port == 8001


def test_loop_ignores_entries_without_desired_status(engine):
    # Entries written before desired_status existed (this machine's real
    # apps) are not revived automatically.
    write_state({("alice", "old"): {"image": "old:1"}})
    container = engine.start_existing("old", "old:1", 8000)
    container.status = "exited"

    assert main.reconcile_all_once(now=1000) == []
    assert container.status == "exited"
    assert engine.events == []


def test_loop_respects_desired_stopped(engine):
    write_state({("alice", "shop"): {"image": "shop:1", "desired_status": "stopped"}})
    container = engine.start_existing("shop", "shop:1", 8000)
    container.status = "exited"

    results = by_app(main.reconcile_all_once(now=1000))

    assert results["shop"]["status"] == "in_sync"
    assert container.status == "exited"


def test_loop_backs_off_after_failure(engine):
    write_state({("alice", "shop"): {"image": "shop:bad", "desired_status": "running"}})
    engine.add_image("shop:bad")
    engine.unhealthy_images.add("shop:bad")
    interval = main.RECONCILE_INTERVAL_SECONDS

    first = by_app(main.reconcile_all_once(now=1000))["shop"]
    assert first["status"] == "failed"
    assert main.RECONCILE_BACKOFF["shop"] == (1, 1000 + interval * 2)

    soon = by_app(main.reconcile_all_once(now=1001))["shop"]
    assert soon["status"] == "backoff"

    later = by_app(main.reconcile_all_once(now=1000 + interval * 2))["shop"]
    assert later["status"] == "failed"
    assert main.RECONCILE_BACKOFF["shop"][0] == 2

    # Backoff is capped.
    main.RECONCILE_BACKOFF["shop"] = (20, 0)
    main.reconcile_all_once(now=5000)
    assert main.RECONCILE_BACKOFF["shop"][1] == 5000 + main.RECONCILE_MAX_BACKOFF_SECONDS

    with open("deployment_logs.json") as file:
        events = [log["event"] for log in json.load(file)["logs"]]
    assert "reconcile_failed" in events


def test_loop_clears_backoff_after_success(engine):
    write_state({("alice", "shop"): {"image": "shop:1", "desired_status": "running"}})
    engine.add_image("shop:1")
    main.RECONCILE_BACKOFF["shop"] = (3, 0)

    assert by_app(main.reconcile_all_once(now=1000))["shop"]["status"] == "deployed"
    assert "shop" not in main.RECONCILE_BACKOFF


def test_loop_skips_app_being_deployed(engine):
    write_state({("alice", "shop"): {"image": "shop:1", "desired_status": "running"}})
    engine.add_image("shop:1")
    assert main.reserve_application_name("shop")
    try:
        assert by_app(main.reconcile_all_once(now=1000))["shop"]["status"] == "busy"
        assert "shop" not in engine.containers
    finally:
        main.release_application_name("shop")


def test_loop_without_desired_state_file(engine):
    assert main.reconcile_all_once(now=1000) == []


def test_auto_reconcile_can_be_disabled(monkeypatch):
    monkeypatch.setenv("DEPLOYHUB_AUTO_RECONCILE", "0")
    assert main.auto_reconcile_enabled() is False
    monkeypatch.delenv("DEPLOYHUB_AUTO_RECONCILE")
    assert main.auto_reconcile_enabled() is True


# ---------------------------------------------------------------------------
# Desired status is recorded by lifecycle routes and deploys
# ---------------------------------------------------------------------------

def test_user_stop_is_not_undone_by_loop(engine):
    write_state({("alice", "shop"): {"image": "shop:1", "desired_status": "running"}})
    container = engine.start_existing("shop", "shop:1", 8000)

    assert main.stop_application("shop", current_user="alice")["status"] == "stopped"
    assert desired("alice", "shop")["desired_status"] == "stopped"

    main.reconcile_all_once(now=1000)
    assert container.status == "exited"


def test_user_start_sets_running(engine):
    write_state({("alice", "shop"): {"image": "shop:1", "desired_status": "stopped"}})
    engine.start_existing("shop", "shop:1", 8000).status = "exited"

    assert main.start_application("shop", current_user="alice")["status"] == "started"
    assert desired("alice", "shop")["desired_status"] == "running"


def test_successful_restart_sets_running(engine):
    write_state({("alice", "shop"): {"image": "shop:1", "desired_status": "stopped"}})
    engine.start_existing("shop", "shop:1", 8000).status = "exited"

    assert main.restart_application("shop", current_user="alice")["status"] == "restarted"
    assert desired("alice", "shop")["desired_status"] == "running"


def test_admin_stop_sets_stopped(engine):
    write_state({("alice", "shop"): {"image": "shop:1", "desired_status": "running"}})
    engine.start_existing("shop", "shop:1", 8000)

    assert main.admin_stop_application("shop", admin_user="root")["status"] == "stopped"
    assert desired("alice", "shop")["desired_status"] == "stopped"


def test_repository_deploy_opts_in_to_auto_reconcile(engine, fake_repo_commands):
    result = main.deploy_repository_sync(
        {"repository": "https://github.com/example/shop.git", "application": "shop"},
        "alice",
    )
    assert result["status"] == "success", result
    assert desired("alice", "shop")["desired_status"] == "running"


# ---------------------------------------------------------------------------
# Manual route
# ---------------------------------------------------------------------------

def test_route_reconciles_only_callers_app(engine):
    write_state({("alice", "shop"): {"image": "shop:1"}})
    engine.add_image("shop:1")

    response = main.reconcile("shop", current_user="alice")

    assert response["status"] == "completed"
    assert response["applications"][0]["status"] == "deployed"


def test_route_rejects_other_users_app(engine):
    write_state({("alice", "shop"): {"image": "shop:1"}})
    with pytest.raises(HTTPException) as error:
        main.reconcile("shop", current_user="mallory")
    assert error.value.status_code == 404


def test_route_refuses_while_app_is_busy(engine):
    write_state({("alice", "shop"): {"image": "shop:1"}})
    assert main.reserve_application_name("shop")
    try:
        assert main.reconcile("shop", current_user="alice")["status"] == "error"
    finally:
        main.release_application_name("shop")
