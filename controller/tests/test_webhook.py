"""Webhook tests (audit issue S1).

Before the fix, POST /webhook needed no authentication and replaced a
user-format desired_state.json with {"applications": {...}}, erasing
every user's applications.
"""

import asyncio
import hashlib
import hmac
import json

import pytest
from fastapi import HTTPException
from starlette.requests import Request

import main

SECRET = "test-webhook-secret"


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEPLOYHUB_WEBHOOK_SECRET", SECRET)
    desired = {
        "users": {
            "alice": {
                "applications": {
                    "python-test-app": {
                        "version": "old",
                        "image": "ghcr.io/x/python-test-app:old",
                        "port": 8000,
                        "environment": {"APP_ENV": "production"},
                    }
                }
            },
            "bob": {
                "applications": {
                    "bob-app": {"version": "1", "image": "bob-app:1", "port": 8001}
                }
            },
        }
    }
    with open("desired_state.json", "w") as file:
        json.dump(desired, file)
    return desired


def read_state():
    with open("desired_state.json") as file:
        return json.load(file)


def sign(body, secret=SECRET):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def call_webhook(body, signature=None):
    if isinstance(body, dict):
        body = json.dumps(body).encode()
    headers = [(b"content-type", b"application/json")]
    if signature is not None:
        headers.append((b"x-deployhub-signature", signature.encode()))
    scope = {"type": "http", "method": "POST", "path": "/webhook", "headers": headers}
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return asyncio.run(main.webhook(Request(scope, receive)))


def payload(app="python-test-app", commit="abc123"):
    return {
        "event": "push",
        "repository": app,
        "commit": commit,
        "image": f"ghcr.io/x/{app}:{commit}",
    }


def expect_status(code, body, signature=None):
    with pytest.raises(HTTPException) as error:
        call_webhook(body, signature)
    assert error.value.status_code == code
    return error.value


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

def test_unsigned_request_is_rejected_and_state_unchanged(state):
    expect_status(401, payload())
    assert read_state() == state


def test_wrong_signature_is_rejected(state):
    body = json.dumps(payload()).encode()
    expect_status(401, body, sign(body, secret="wrong-secret"))
    assert read_state() == state


def test_signature_must_match_exact_body(state):
    signed = json.dumps(payload(commit="aaa")).encode()
    tampered = json.dumps(payload(commit="evil")).encode()
    expect_status(401, tampered, sign(signed))
    assert read_state() == state


def test_webhook_disabled_without_configured_secret(state, monkeypatch):
    monkeypatch.delenv("DEPLOYHUB_WEBHOOK_SECRET")
    body = json.dumps(payload()).encode()
    error = expect_status(503, body, sign(body))
    assert "DEPLOYHUB_WEBHOOK_SECRET" in error.detail
    assert read_state() == state


# ---------------------------------------------------------------------------
# State handling
# ---------------------------------------------------------------------------

def test_signed_request_updates_only_target_app(state):
    body = json.dumps(payload(commit="new1")).encode()

    result = call_webhook(body, sign(body))

    assert result["status"] == "success"
    assert result["user_id"] == "alice"
    after = read_state()
    app = after["users"]["alice"]["applications"]["python-test-app"]
    assert app["image"] == "ghcr.io/x/python-test-app:new1"
    assert app["version"] == "new1"
    # Everything else about the app is kept.
    assert app["port"] == 8000
    assert app["environment"] == {"APP_ENV": "production"}
    # Other users' applications are untouched; no legacy key is created.
    assert after["users"]["bob"] == state["users"]["bob"]
    assert "applications" not in after


def test_unknown_application_is_not_created(state):
    body = json.dumps(payload(app="intruder-app")).encode()
    expect_status(404, body, sign(body))
    assert read_state() == state


@pytest.mark.parametrize("bad", [
    b"not json",
    b"[1, 2]",
    json.dumps({"repository": "python-test-app"}).encode(),
    json.dumps({"repository": "", "image": "x:1"}).encode(),
    json.dumps({"repository": "python-test-app", "image": ["x"]}).encode(),
])
def test_malformed_payload_is_rejected(state, bad):
    expect_status(400, bad, sign(bad))
    assert read_state() == state


def test_webhook_update_is_logged_for_owner(state):
    body = json.dumps(payload(commit="logme")).encode()
    call_webhook(body, sign(body))

    with open("deployment_logs.json") as file:
        log = json.load(file)["logs"][0]
    assert log["event"] == "webhook_update"
    assert log["user_id"] == "alice"
    assert "logme" in log["message"]
