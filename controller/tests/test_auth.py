"""Password storage and login tests (audit issue S2).

Before the fix, passwords were stored as unsalted SHA-256, registration
accepted any password length, and failed logins were not limited.
"""

import asyncio
import hashlib
import json

import jwt
import pytest
from starlette.requests import Request

import main


@pytest.fixture(autouse=True)
def auth_env(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    # Cheaper scrypt cost so the suite stays fast; production values are
    # checked separately in test_production_parameters.
    monkeypatch.setattr(main, "SCRYPT_N", 2 ** 10)
    monkeypatch.setattr(main, "SCRYPT_P", 1)
    main.LOGIN_FAILURES.clear()
    yield
    main.LOGIN_FAILURES.clear()


def sha256(password):
    return hashlib.sha256(password.encode()).hexdigest()


def write_users(users):
    with open("users.json", "w") as file:
        json.dump({"users": users}, file)


def read_users():
    with open("users.json") as file:
        return json.load(file)["users"]


def call(route, body, ip="10.0.0.1"):
    raw = json.dumps(body).encode()
    scope = {
        "type": "http", "method": "POST", "path": "/",
        "headers": [(b"content-type", b"application/json")],
        "client": (ip, 50000),
    }
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": raw, "more_body": False}

    response = asyncio.run(route(Request(scope, receive)))
    if hasattr(response, "status_code"):  # JSONResponse
        return response.status_code, json.loads(response.body)
    return 200, response


def login(username, password, ip="10.0.0.1"):
    return call(main.login, {"username": username, "password": password}, ip)


def register(username, password):
    return call(main.register, {"username": username, "password": password})[1]


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def test_production_parameters():
    # The fixture lowers the cost for speed; check the shipped values.
    source = open(main.__file__).read()
    assert "SCRYPT_N = 2 ** 14" in source
    assert "SCRYPT_R = 8" in source
    assert "SCRYPT_P = 5" in source


def test_hash_is_salted_scrypt():
    first = main.hash_password("correct horse")
    second = main.hash_password("correct horse")

    assert first.startswith("scrypt$") and second.startswith("scrypt$")
    assert first != second  # random salt
    assert "correct horse" not in first
    assert main.verify_password("correct horse", first) == (True, False)
    assert main.verify_password("wrong", first) == (False, False)


def test_legacy_sha256_is_accepted_and_flagged():
    assert main.verify_password("old-pass", sha256("old-pass")) == (True, True)
    assert main.verify_password("nope", sha256("old-pass")) == (False, False)


def test_older_scrypt_parameters_are_flagged(monkeypatch):
    old = main.hash_password("pw-123456")
    monkeypatch.setattr(main, "SCRYPT_N", 2 ** 11)
    assert main.verify_password("pw-123456", old) == (True, True)


@pytest.mark.parametrize("stored", [None, "", "plaintext", "scrypt$bad", "scrypt$1$2$3$%%%$%%%"])
def test_malformed_stored_hash_never_matches(stored):
    assert main.verify_password("anything", stored) == (False, False)


# ---------------------------------------------------------------------------
# Login and migration
# ---------------------------------------------------------------------------

def test_legacy_account_logs_in_and_is_migrated():
    write_users({
        "old": {"user_id": "old", "username": "old", "password_hash": sha256("legacy-pass"), "role": "admin"},
        "other": {"user_id": "other", "username": "other", "password_hash": sha256("x"), "role": "user"},
    })

    status, result = login("old", "legacy-pass")

    assert status == 200 and result["status"] == "success"
    assert result["role"] == "admin"
    users = read_users()
    assert users["old"]["password_hash"].startswith("scrypt$")
    assert users["old"]["role"] == "admin"
    # Accounts that have not logged in are left as they were.
    assert users["other"]["password_hash"] == sha256("x")

    # Still works after migration; wrong password still fails.
    assert login("old", "legacy-pass")[1]["status"] == "success"
    assert login("old", "wrong")[1]["status"] == "error"


def test_login_token_identifies_user():
    write_users({"amy": {"user_id": "amy", "username": "amy", "password_hash": main.hash_password("pw-amy-123"), "role": "user"}})
    token = login("amy", "pw-amy-123")[1]["token"]
    claims = jwt.decode(token, main.SECRET_KEY, algorithms=["HS256"])
    assert claims["user_id"] == "amy"


def test_unknown_user_and_wrong_password_look_the_same():
    write_users({"amy": {"user_id": "amy", "username": "amy", "password_hash": main.hash_password("pw-amy-123")}})
    assert login("ghost", "whatever")[1] == login("amy", "wrong-pass")[1]


@pytest.mark.parametrize("body", [
    {"username": "amy", "password": 12345678},
    {"username": ["amy"], "password": "pw-amy-123"},
    {"username": "amy", "password": "x" * 2000},
])
def test_odd_login_input_is_rejected(body):
    write_users({"amy": {"user_id": "amy", "username": "amy", "password_hash": main.hash_password("pw-amy-123")}})
    assert call(main.login, body)[1]["status"] == "error"


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def test_register_stores_scrypt_and_role_user():
    write_users({})
    assert register("newbie", "long-enough-pw")["status"] == "success"
    user = read_users()["newbie"]
    assert user["password_hash"].startswith("scrypt$")
    assert user["role"] == "user"
    assert login("newbie", "long-enough-pw")[1]["status"] == "success"


@pytest.mark.parametrize("username,password", [
    ("newbie", "short"),
    ("ab", "long-enough-pw"),
    ("has space", "long-enough-pw"),
    ("../etc", "long-enough-pw"),
    ("x" * 33, "long-enough-pw"),
])
def test_register_rejects_weak_or_odd_input(username, password):
    write_users({})
    assert register(username, password)["status"] == "error"
    assert read_users() == {}


def test_register_still_rejects_existing_user():
    write_users({"amy": {"user_id": "amy", "username": "amy", "password_hash": "h"}})
    assert register("amy", "long-enough-pw")["message"] == "User already exists"


# ---------------------------------------------------------------------------
# Throttling
# ---------------------------------------------------------------------------

def test_lockout_after_repeated_failures():
    write_users({"amy": {"user_id": "amy", "username": "amy", "password_hash": main.hash_password("pw-amy-123")}})
    for _ in range(main.LOGIN_MAX_FAILURES):
        assert login("amy", "wrong-pass")[0] == 200

    status, result = login("amy", "pw-amy-123")  # even the right password
    assert status == 429
    assert "Too many failed sign-in attempts" in result["message"]
    assert "token" not in result


def test_lockout_applies_per_username_across_ips():
    write_users({"amy": {"user_id": "amy", "username": "amy", "password_hash": main.hash_password("pw-amy-123")}})
    for n in range(main.LOGIN_MAX_FAILURES):
        login("amy", "wrong-pass", ip=f"10.0.1.{n}")
    assert login("amy", "pw-amy-123", ip="10.9.9.9")[0] == 429


def test_lockout_applies_per_ip_across_usernames():
    write_users({"amy": {"user_id": "amy", "username": "amy", "password_hash": main.hash_password("pw-amy-123")}})
    for n in range(main.LOGIN_MAX_FAILURES_PER_IP):
        login(f"guess{n}", "wrong-pass", ip="10.6.6.6")
    assert login("amy", "pw-amy-123", ip="10.6.6.6")[0] == 429
    assert login("amy", "pw-amy-123", ip="10.0.0.2")[1]["status"] == "success"


def test_a_few_typos_on_shared_address_do_not_lock_others():
    write_users({
        "amy": {"user_id": "amy", "username": "amy", "password_hash": main.hash_password("pw-amy-123")},
        "bob": {"user_id": "bob", "username": "bob", "password_hash": main.hash_password("pw-bob-123")},
    })
    for _ in range(main.LOGIN_MAX_FAILURES):
        login("amy", "typo", ip="127.0.0.1")
    assert login("amy", "pw-amy-123", ip="127.0.0.1")[0] == 429
    assert login("bob", "pw-bob-123", ip="127.0.0.1")[1]["status"] == "success"


def test_success_resets_username_failures():
    write_users({"amy": {"user_id": "amy", "username": "amy", "password_hash": main.hash_password("pw-amy-123")}})
    for _ in range(main.LOGIN_MAX_FAILURES - 1):
        login("amy", "wrong-pass", ip="10.0.2.1")
    assert login("amy", "pw-amy-123", ip="10.0.2.2")[1]["status"] == "success"
    for _ in range(main.LOGIN_MAX_FAILURES - 1):
        login("amy", "wrong-pass", ip="10.0.2.3")
    assert login("amy", "pw-amy-123", ip="10.0.2.4")[1]["status"] == "success"


def test_lockout_expires_after_window():
    for _ in range(main.LOGIN_MAX_FAILURES):
        main.record_login_failure("amy", "10.0.3.1", now=1000)
    assert main.login_retry_after("amy", "10.0.3.9", now=1001) > 0
    later = 1000 + main.LOGIN_FAILURE_WINDOW_SECONDS
    assert main.login_retry_after("amy", "10.0.3.9", now=later) == 0
    assert ("user", "amy") not in main.LOGIN_FAILURES
