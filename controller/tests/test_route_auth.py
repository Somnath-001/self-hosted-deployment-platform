"""Route authentication tests (audit issue S3).

Before the fix, POST /deploy-test (replaces the python-test-app
container) and GET /docker-state (lists every container on the host)
needed no authentication.
"""

import json

import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute

import main

# Routes that are intentionally reachable without a bearer token.
PUBLIC_ROUTES = {
    ("POST", "/auth/register"),
    ("POST", "/auth/login"),
    ("GET", "/"),
    ("GET", "/health"),
    ("GET", "/dashboard"),
    ("GET", "/login"),
    ("GET", "/register"),
    ("GET", "/admin"),          # HTML shell; its data calls need an admin token
    ("GET", "/overview"),
    ("GET", "/architecture"),
    ("GET", "/security"),
    ("GET", "/auth.css"),
    ("GET", "/pages.css"),
    ("POST", "/webhook"),       # HMAC-signed instead (see test_webhook.py)
}

ADMIN_ROUTES = {
    ("POST", "/deploy-test"),
    ("GET", "/docker-state"),
    ("GET", "/admin/applications"),
    ("POST", "/admin/applications/{application}/stop"),
    ("GET", "/admin/audit"),
}


def dependency_calls(dependant):
    for dependency in dependant.dependencies:
        yield dependency.call
        yield from dependency_calls(dependency)


def app_routes():
    for route in main.app.routes:
        if isinstance(route, APIRoute):
            for method in route.methods:
                yield method, route.path, set(dependency_calls(route.dependant))


def test_every_non_public_route_requires_login():
    unprotected = [
        (method, path)
        for method, path, calls in app_routes()
        if (method, path) not in PUBLIC_ROUTES
        and main.get_current_user not in calls
    ]
    assert unprotected == []


def test_admin_routes_require_admin_role():
    routes = {(method, path): calls for method, path, calls in app_routes()}
    for key in ADMIN_ROUTES:
        assert key in routes, f"route {key} missing"
        assert main.require_admin in routes[key], f"{key} is not admin-only"


@pytest.fixture
def users(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    with open("users.json", "w") as file:
        json.dump({"users": {
            "alice": {"user_id": "alice", "role": "user"},
            "root": {"user_id": "root", "role": "admin"},
        }}, file)


def test_require_admin_rejects_normal_user(users):
    with pytest.raises(HTTPException) as error:
        main.require_admin("alice")
    assert error.value.status_code == 403


def test_require_admin_accepts_admin(users):
    assert main.require_admin("root") == "root"


def test_deploy_test_keeps_rollback_target_and_is_audited(engine):
    engine.start_existing("python-test-app", "ghcr.io/x/python-test-app:prod", 8000)
    engine.add_image("python-test-app:1.0")
    engine.unhealthy_images.add("python-test-app:1.0")

    result = main.deploy_test(admin_user="root")

    # Unhealthy demo image never replaces the running release.
    assert result["status"] == "failed"
    running = engine.containers["python-test-app"]
    assert running.image_ref == "ghcr.io/x/python-test-app:prod"
    assert running.status == "running"

    with open("admin_audit.json") as file:
        event = json.load(file)["events"][0]
    assert event["admin_user"] == "root"
    assert event["action"] == "deploy_test"
    assert event["result"] == "failed"
