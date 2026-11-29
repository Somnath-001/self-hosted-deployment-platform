"""Regression tests for the five minor findings of the PR #1 review."""

import asyncio
import json
import subprocess
from pathlib import Path

import pytest
from starlette.requests import Request

import main

REPO = "https://github.com/example/shop.git"


def call(route, raw, **kwargs):
    scope = {"type": "http", "method": "POST", "path": "/",
             "headers": [(b"content-type", b"application/json")], "client": ("10.0.0.1", 1)}
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": raw, "more_body": False}

    return asyncio.run(route(Request(scope, receive), **kwargs))


# 1. git clone never prompts -------------------------------------------------

def test_clone_cannot_prompt_for_credentials(engine, fake_repo_commands, monkeypatch):
    seen = {}
    fake = main.subprocess.run

    def recording(args, **kwargs):
        if args[:2] == ["git", "clone"]:
            seen.update(kwargs)
        return fake(args, **kwargs)

    monkeypatch.setattr(main.subprocess, "run", recording)
    main.deploy_repository_sync({"repository": REPO, "application": "shop"}, "alice")

    assert seen["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert seen["stdin"] is subprocess.DEVNULL
    assert seen["timeout"] == 120


# 2. Non-object JSON bodies --------------------------------------------------

BAD_BODIES = [b"[]", b'"text"', b"42", b"null", b"{not json", b"\xff\xfe"]


@pytest.mark.parametrize("raw", BAD_BODIES)
@pytest.mark.parametrize("route", ["login", "register"])
def test_auth_routes_reject_non_object_bodies(monkeypatch, tmp_path, route, raw):
    monkeypatch.chdir(tmp_path)
    response = call(getattr(main, route), raw)
    assert response.status_code == 400
    assert json.loads(response.body) == {
        "status": "error", "message": "Request body must be a JSON object"}


@pytest.mark.parametrize("raw", BAD_BODIES)
def test_deploy_rejects_non_object_bodies(engine, raw):
    response = call(main.deploy_repository, raw, current_user="alice")
    assert response.status_code == 400


# 4. Image cleanup ordering ---------------------------------------------------

def test_created_sort_key_handles_trimmed_nanoseconds():
    values = ["2026-11-29T16:52:22.5Z", "2026-11-29T16:52:22.51Z", "2026-11-29T16:52:22Z",
              "2026-11-29T16:52:23.000000001Z", "2026-11-29T22:22:21.9+05:30"]
    ordered = sorted(values, key=main.created_sort_key)
    assert ordered == ["2026-11-29T22:22:21.9+05:30", "2026-11-29T16:52:22Z",
                       "2026-11-29T16:52:22.5Z", "2026-11-29T16:52:22.51Z",
                       "2026-11-29T16:52:23.000000001Z"]


@pytest.mark.parametrize("value", [None, "", "yesterday", "2026-13-45T99:99:99Z"])
def test_created_sort_key_unparseable_is_oldest(value):
    assert main.created_sort_key(value) == 0.0


def test_cleanup_keeps_truly_newest_build(engine):
    labels = {"deployhub.application": "shop"}
    for ref, created in [("deployhub/shop:a", "2026-11-29T16:52:22.5Z"),
                         ("deployhub/shop:b", "2026-11-29T16:52:22.51Z"),
                         ("deployhub/shop:c", "2026-11-29T16:52:22.09Z")]:
        engine.add_image(ref, labels)
        engine.image_meta[engine.images[ref]]["created"] = created

    main.cleanup_application_images("shop", keep=1)

    assert [ref for ref in engine.images if ref.startswith("deployhub/shop:")] == ["deployhub/shop:b"]


# 5. No empty baseline folders ------------------------------------------------

def test_checking_for_a_baseline_creates_nothing(engine, tmp_path):
    contract = tmp_path / "contract.json"
    contract.write_text(json.dumps({"openapi": "3.0.0", "paths": {}}))

    assert main.analyze_api_contract("shop", str(contract))["status"] == "baseline"
    assert not Path("api_contracts").exists()


def test_failed_deploy_leaves_no_baseline_folder(engine, fake_repo_commands):
    fake_repo_commands["repo_files"]["api-contract.json"] = json.dumps({"openapi": "3.0.0", "paths": {}})
    engine.health_policy = lambda container: False

    assert main.deploy_repository_sync({"repository": REPO, "application": "shop"}, "alice")["status"] == "failed"
    assert not Path("api_contracts").exists()


def test_successful_deploy_stores_baseline(engine, fake_repo_commands):
    fake_repo_commands["repo_files"]["api-contract.json"] = json.dumps({"openapi": "3.0.0", "paths": {}})

    assert main.deploy_repository_sync({"repository": REPO, "application": "shop"}, "alice")["status"] == "success"
    assert json.loads(Path("api_contracts/shop/previous.json").read_text())["openapi"] == "3.0.0"
