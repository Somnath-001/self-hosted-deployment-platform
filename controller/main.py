from fastapi import HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi import Depends
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from analyzer.api_analyzer import analyze_changes
from fastapi.responses import FileResponse, JSONResponse
import base64
from contextlib import contextmanager
from fastapi import FastAPI, Request
import json
import docker
import time
import requests
import threading
import shutil
import socket
import subprocess
import tempfile
import re
import hashlib
import hmac
import secrets
import jwt
import uuid
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from starlette.concurrency import run_in_threadpool

app = FastAPI(title="Deployment Controller")

def load_secret_key():
    """Use a configured key or create a private key that survives reloads."""
    configured_key = os.environ.get("DEPLOYHUB_SECRET_KEY")
    if configured_key:
        return configured_key

    key_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".secret_key")
    try:
        with open(key_path, "r") as key_file:
            existing_key = key_file.read().strip()
            if existing_key:
                return existing_key
    except FileNotFoundError:
        pass

    generated_key = secrets.token_hex(32)
    try:
        descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        with open(key_path, "r") as key_file:
            existing_key = key_file.read().strip()
        if not existing_key:
            raise RuntimeError("DeployHub secret key file is empty")
        return existing_key

    with os.fdopen(descriptor, "w") as key_file:
        key_file.write(generated_key)
    return generated_key


SECRET_KEY = load_secret_key()
TOKEN_EXPIRY_HOURS = 24

USERS_FILE = "users.json"
DEPLOYMENT_USER = ContextVar("deployment_user", default=None)
DEPLOYMENT_ID = ContextVar("deployment_id", default=None)
LOG_LOCK = threading.RLock()


# Password storage: salted scrypt (memory-hard, Python standard library).
# Stored as "scrypt$<n>$<r>$<p>$<salt b64>$<hash b64>".
# Parameters follow OWASP's scrypt option N=2^14, r=8, p=5 (~16 MiB).
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 5
SCRYPT_SALT_BYTES = 16
SCRYPT_KEY_BYTES = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024
LEGACY_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 1024
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")


def _scrypt(password, salt, n, r, p):
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=SCRYPT_MAXMEM,
        dklen=SCRYPT_KEY_BYTES
    )


def hash_password(password):
    salt = secrets.token_bytes(SCRYPT_SALT_BYTES)
    key = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return "$".join([
        "scrypt",
        str(SCRYPT_N),
        str(SCRYPT_R),
        str(SCRYPT_P),
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(key).decode("ascii"),
    ])


def verify_password(password, stored_hash):
    """Return (matches, needs_rehash).

    Accepts the current scrypt format and the old unsalted SHA-256 hex
    digests, so existing accounts keep working; those (and scrypt hashes
    made with older parameters) are flagged for re-hashing.
    """
    if not isinstance(stored_hash, str):
        return False, False

    if stored_hash.startswith("scrypt$"):
        try:
            _, n, r, p, salt_b64, key_b64 = stored_hash.split("$")
            n, r, p = int(n), int(r), int(p)
            salt = base64.b64decode(salt_b64)
            expected = base64.b64decode(key_b64)
            actual = _scrypt(password, salt, n, r, p)
        except (ValueError, TypeError):
            return False, False
        matches = hmac.compare_digest(actual, expected)
        outdated = (n, r, p) != (SCRYPT_N, SCRYPT_R, SCRYPT_P)
        return matches, matches and outdated

    if LEGACY_SHA256_PATTERN.match(stored_hash):
        legacy = hashlib.sha256(password.encode("utf-8")).hexdigest()
        matches = hmac.compare_digest(legacy, stored_hash)
        return matches, matches

    return False, False


# A real hash to check against when the username does not exist, so a
# missing account takes as long as a wrong password.
DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(16))


# Failed-login throttling (in memory, per controller process).
# Per username: stops password guessing against one account.
LOGIN_MAX_FAILURES = 5
# Per client address: higher, because on a self-hosted install most
# people sign in from the same address (often 127.0.0.1) and a few typos
# must not lock everyone out.
LOGIN_MAX_FAILURES_PER_IP = 20
LOGIN_FAILURE_WINDOW_SECONDS = 15 * 60
LOGIN_FAILURES = {}
LOGIN_FAILURES_LOCK = threading.Lock()


def _login_throttle_keys(username, client_ip):
    return [
        (("user", username), LOGIN_MAX_FAILURES),
        (("ip", client_ip), LOGIN_MAX_FAILURES_PER_IP),
    ]


def login_retry_after(username, client_ip, now=None):
    """Seconds until another attempt is allowed, or 0."""
    now = time.time() if now is None else now
    wait = 0
    with LOGIN_FAILURES_LOCK:
        for key, limit in _login_throttle_keys(username, client_ip):
            recent = [
                t for t in LOGIN_FAILURES.get(key, [])
                if now - t < LOGIN_FAILURE_WINDOW_SECONDS
            ]
            if recent:
                LOGIN_FAILURES[key] = recent
            else:
                LOGIN_FAILURES.pop(key, None)
            if len(recent) >= limit:
                wait = max(wait, int(recent[0] + LOGIN_FAILURE_WINDOW_SECONDS - now) + 1)
    return wait


def record_login_failure(username, client_ip, now=None):
    now = time.time() if now is None else now
    with LOGIN_FAILURES_LOCK:
        for key, _ in _login_throttle_keys(username, client_ip):
            LOGIN_FAILURES.setdefault(key, []).append(now)


def clear_login_failures(username):
    with LOGIN_FAILURES_LOCK:
        LOGIN_FAILURES.pop(("user", username), None)


def load_users():
    try:
        with open(USERS_FILE, "r") as file:
            return json.load(file)
    except FileNotFoundError:
        return {"users": {}}


# Serialises every read-modify-write of users.json in this process.
USERS_LOCK = threading.Lock()


def save_users(users):
    write_json_atomically(USERS_FILE, users)


def create_token(user_id):
    user = load_users().get("users", {}).get(user_id, {})
    payload = {
        "user_id": user_id,
        "role": user.get("role", "user"),
        "exp": datetime.now(timezone.utc)
        + timedelta(hours=TOKEN_EXPIRY_HOURS)
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm="HS256"
    )


def get_current_role(user_id):
    return load_users().get("users", {}).get(user_id, {}).get("role", "user")


def record_admin_audit(admin_user, action, application, owner, result):
    audit_file = "admin_audit.json"
    try:
        with open(audit_file, "r") as file:
            audit = json.load(file)
    except FileNotFoundError:
        audit = {"events": []}
    audit["events"].insert(0, {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "admin_user": admin_user,
        "action": action,
        "application": application,
        "owner": owner,
        "result": result,
    })
    audit["events"] = audit["events"][:500]
    with open(audit_file, "w") as file:
        json.dump(audit, file, indent=2)


security = HTTPBearer()


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    token = credentials.credentials

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=["HS256"]
        )

        return payload["user_id"]

    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=401,
            detail="Token expired"
        )

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid token"
        )



def require_admin(current_user: str = Depends(get_current_user)):
    if get_current_role(current_user) != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return current_user

def get_user_application(current_user, application):

    try:
        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)

    except FileNotFoundError:
        raise HTTPException(
            status_code=404,
            detail="Application not found"
        )

    user_data = desired_state.get("users", {}).get(current_user)

    if not user_data:
        raise HTTPException(
            status_code=404,
            detail="Application not found"
        )

    applications = user_data.get("applications", {})

    if application not in applications:
        raise HTTPException(
            status_code=404,
            detail="Application not found"
        )

    return applications[application]

async def read_json_object(request):
    """The request body as a dict, or None if it is not a JSON object."""
    try:
        payload = await request.json()
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def bad_body_response():
    return JSONResponse(
        status_code=400,
        content={
            "status": "error",
            "message": "Request body must be a JSON object"
        }
    )


@app.post("/auth/register")
async def register(request: Request):

    payload = await read_json_object(request)
    if payload is None:
        return bad_body_response()

    username = payload.get("username")
    password = payload.get("password")

    if not username or not password:
        return {
            "status": "error",
            "message": "Username and password are required"
        }

    if not isinstance(username, str) or not USERNAME_PATTERN.match(username):
        return {
            "status": "error",
            "message": (
                "Username must be 3-32 characters: letters, digits, "
                "'.', '_' or '-', starting with a letter or digit"
            )
        }

    if (
        not isinstance(password, str)
        or not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH
    ):
        return {
            "status": "error",
            "message": f"Password must be at least {MIN_PASSWORD_LENGTH} characters"
        }

    if username in load_users()["users"]:
        return {
            "status": "error",
            "message": "User already exists"
        }

    # Hash outside the lock (it takes ~140 ms), then re-read and re-check
    # under the lock so concurrent changes are neither lost nor doubled.
    password_hash = await run_in_threadpool(hash_password, password)

    with USERS_LOCK:
        users = load_users()

        if username in users["users"]:
            return {
                "status": "error",
                "message": "User already exists"
            }

        users["users"][username] = {
            "user_id": username,
            "username": username,
            "password_hash": password_hash,
            "role": "user"
        }

        save_users(users)

    return {
        "status": "success",
        "message": "User registered successfully",
        "user_id": username
    }

@app.post("/auth/login")
async def login(request: Request):

    payload = await read_json_object(request)
    if payload is None:
        return bad_body_response()

    username = payload.get("username")
    password = payload.get("password")

    if not username or not password:
        return {
            "status": "error",
            "message": "Username and password are required"
        }

    if (
        not isinstance(username, str)
        or not isinstance(password, str)
        or len(password) > MAX_PASSWORD_LENGTH
    ):
        return {
            "status": "error",
            "message": "Invalid username or password"
        }

    client_ip = request.client.host if request.client else "unknown"

    retry_after = login_retry_after(username, client_ip)
    if retry_after:
        minutes = max(1, (retry_after + 59) // 60)
        return JSONResponse(
            status_code=429,
            headers={"Retry-After": str(retry_after)},
            content={
                "status": "error",
                "message": (
                    "Too many failed sign-in attempts. "
                    f"Try again in {minutes} minute{'s' if minutes != 1 else ''}."
                )
            }
        )

    users = load_users()

    user = users["users"].get(username)

    # scrypt is deliberately slow; run it off the event loop.
    if user:
        matches, needs_rehash = await run_in_threadpool(
            verify_password, password, user.get("password_hash")
        )
    else:
        await run_in_threadpool(verify_password, password, DUMMY_PASSWORD_HASH)
        matches, needs_rehash = False, False

    if not matches:
        record_login_failure(username, client_ip)
        return {
            "status": "error",
            "message": "Invalid username or password"
        }

    clear_login_failures(username)

    # Upgrade old SHA-256 (or older scrypt) hashes now that we know the
    # password; the account keeps working with no reset needed.
    if needs_rehash:
        old_hash = user.get("password_hash")
        new_hash = await run_in_threadpool(hash_password, password)
        # Re-read under the lock and change only this user's hash, and only
        # if nobody changed it meanwhile; other accounts are untouched.
        with USERS_LOCK:
            current = load_users()
            stored = current.get("users", {}).get(username)
            if stored is not None and stored.get("password_hash") == old_hash:
                stored["password_hash"] = new_hash
                save_users(current)

    token = create_token(username)
    role = user.get("role", "user")

    return {
        "status": "success",
        "message": "Login successful",
        "user_id": username,
        "role": role,
        "token": token
    }

docker_client = docker.from_env()

def dashboard_file(filename, media_type=None):
    """Serve dashboard assets regardless of the controller's launch directory."""
    path = os.path.join(PROJECT_ROOT, "dashboard", filename)
    return FileResponse(path, media_type=media_type)

@app.get("/dashboard")
def dashboard():
    return dashboard_file("index.html")

@app.get("/login")
def login_page():
    return dashboard_file("login.html")

@app.get("/register")
def register_page():
    return dashboard_file("register.html")

@app.get("/auth.css")
def auth_stylesheet():
    return dashboard_file("auth.css", media_type="text/css")

@app.get("/admin")
def admin_dashboard():
    return dashboard_file("admin.html")

@app.get("/overview")
def overview_page():
    return dashboard_file("overview.html")

@app.get("/architecture")
def architecture_page():
    return dashboard_file("architecture.html")

@app.get("/security")
def security_page():
    return dashboard_file("security.html")

@app.get("/pages.css")
def presentation_stylesheet():
    return dashboard_file("pages.css", media_type="text/css")

RECONCILE_INTERVAL_SECONDS = int(os.environ.get("DEPLOYHUB_RECONCILE_INTERVAL", "30"))
RECONCILE_MAX_BACKOFF_SECONDS = 900
# application -> (consecutive failures, earliest next attempt as time.time())
RECONCILE_BACKOFF = {}
DESIRED_STATUSES = ("running", "stopped")


def auto_reconcile_enabled():
    return os.environ.get("DEPLOYHUB_AUTO_RECONCILE", "1") != "0"


def reconciliation_loop():
    while True:
        if auto_reconcile_enabled():
            try:
                reconcile_all_once()
            except Exception as error:
                print(f"Reconciliation error: {error}")
        time.sleep(RECONCILE_INTERVAL_SECONDS)


def reconcile_all_once(now=None):
    """Bring every opted-in application to its desired state once.

    Only applications with an explicit desired_status are reconciled
    automatically. Entries written before desired_status existed are
    left alone (they can still be reconciled through the API), so
    enabling the loop never revives old, stopped applications.
    An application whose reconciliation fails is retried with
    exponential backoff instead of every interval.
    """
    now = time.time() if now is None else now

    try:
        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)
    except FileNotFoundError:
        return []

    results = []

    for user_id, user_data in desired_state.get("users", {}).items():
        for application, config in user_data.get("applications", {}).items():

            if config.get("desired_status") not in DESIRED_STATUSES:
                continue

            failures, retry_at = RECONCILE_BACKOFF.get(application, (0, 0))
            if now < retry_at:
                results.append({
                    "user_id": user_id,
                    "application": application,
                    "status": "backoff",
                    "retry_in_seconds": int(retry_at - now)
                })
                continue

            # Skip apps that a deployment or another reconcile is changing.
            if not reserve_application_name(application):
                results.append({
                    "user_id": user_id,
                    "application": application,
                    "status": "busy"
                })
                continue

            try:
                # The snapshot read above may be seconds old by now (each
                # reconcile can take a while); act only on the current entry.
                config = load_application_config(user_id, application)
                if config is None or config.get("desired_status") not in DESIRED_STATUSES:
                    results.append({
                        "user_id": user_id,
                        "application": application,
                        "status": "skipped",
                        "reason": "Desired state changed during this pass"
                    })
                    continue
                result = reconcile_application(user_id, application, config)
            except Exception as error:
                result = {
                    "user_id": user_id,
                    "application": application,
                    "status": "failed",
                    "reason": str(error)
                }
            finally:
                release_application_name(application)

            if result["status"] in ("failed", "rolled_back"):
                failures += 1
                delay = min(
                    RECONCILE_INTERVAL_SECONDS * (2 ** failures),
                    RECONCILE_MAX_BACKOFF_SECONDS
                )
                RECONCILE_BACKOFF[application] = (failures, now + delay)
                record_log(
                    application,
                    "reconcile_failed",
                    "failed",
                    f"Automatic reconciliation failed ({failures} in a row); "
                    f"next attempt in {delay} s",
                    user_id=user_id
                )
            else:
                RECONCILE_BACKOFF.pop(application, None)

            if result["status"] != "in_sync":
                print(f"Reconciliation: {application} -> {result['status']}")

            results.append(result)

    return results


def reconcile_application(user_id, application, config):
    """Make one application's container match its desired-state entry."""
    desired_image = config.get("image")
    base = {"user_id": user_id, "application": application}

    if not desired_image:
        return {**base, "status": "skipped", "reason": "No desired image"}

    desired_status = config.get("desired_status", "running")
    container = find_container_by_name(application)

    if desired_status == "stopped":
        if container is not None and container.status == "running":
            container.stop()
            record_log(
                application,
                "reconcile_stopped",
                "success",
                "Container was running but the desired status is stopped",
                user_id=user_id
            )
            return {**base, "status": "stopped"}
        return {**base, "status": "in_sync", "desired_status": "stopped"}

    if (
        container is not None
        and container.status == "running"
        and desired_image in container.image.tags
    ):
        return {**base, "status": "in_sync", "image": desired_image}

    previous_image = None
    previous_config = None
    if container is not None:
        previous_image = get_container_image_ref(container)
        previous_config = get_container_config(container)

    deployment = deploy_container(
        application,
        desired_image,
        previous_image=previous_image,
        config=config,
        previous_config=previous_config
    )

    deployment_status = deployment.get("status")
    if deployment_status == "healthy":
        status = "deployed"
    elif deployment_status == "rolled_back":
        status = "rolled_back"
    else:
        status = "failed"

    result = {**base, "status": status, "deployment": deployment}
    if previous_image:
        result["previous_image"] = previous_image
    return result


def load_application_config(user_id, application):
    """Current desired-state entry for one user's app, or None."""
    try:
        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)
    except FileNotFoundError:
        return None
    return (
        desired_state.get("users", {})
        .get(user_id, {})
        .get("applications", {})
        .get(application)
    )


def set_desired_status(user_id, application, status):
    """Record whether the owner wants the application running or stopped."""
    with editing_desired_state() as desired_state:
        config = (
            desired_state.get("users", {})
            .get(user_id, {})
            .get("applications", {})
            .get(application)
        )
        if config is None:
            raise LeaveDesiredStateUnchanged()
        config["desired_status"] = status
        return True
    return False


@app.get("/")
def home():
    return dashboard_file("overview.html")


@app.get("/health")
def health():
    return {
        "status": "healthy"
    }


WEBHOOK_SIGNATURE_HEADER = "X-DeployHub-Signature"


def verify_webhook_signature(body, signature_header):
    """Check an HMAC-SHA256 signature of the raw request body.

    The sender signs the exact bytes it sends with the shared secret in
    DEPLOYHUB_WEBHOOK_SECRET and sends "sha256=<hex digest>" in the
    X-DeployHub-Signature header. With no secret configured the webhook
    is disabled rather than left open.
    """
    secret = os.environ.get("DEPLOYHUB_WEBHOOK_SECRET", "")

    if not secret:
        raise HTTPException(
            status_code=503,
            detail="Webhook disabled: DEPLOYHUB_WEBHOOK_SECRET is not set"
        )

    if not signature_header or not signature_header.startswith("sha256="):
        raise HTTPException(status_code=401, detail="Missing webhook signature")

    expected = hmac.new(
        secret.encode("utf-8"),
        body,
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(expected, signature_header[len("sha256="):]):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")


def write_json_atomically(path, data):
    """Write JSON so a crash mid-write never leaves a truncated file."""
    directory = os.path.dirname(os.path.abspath(path))
    descriptor, temp_path = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w") as file:
            json.dump(data, file, indent=2)
        os.replace(temp_path, path)
    except BaseException:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise


# Serialises every read-modify-write of desired_state.json in this process.
DESIRED_STATE_LOCK = threading.RLock()


class LeaveDesiredStateUnchanged(Exception):
    """Raise inside editing_desired_state() to skip the write."""


@contextmanager
def editing_desired_state():
    """Load desired_state.json under a lock, let the caller change it,
    then write it back atomically. The file is re-read inside the lock,
    so changes made by other requests are never overwritten."""
    with DESIRED_STATE_LOCK:
        try:
            with open("desired_state.json", "r") as file:
                desired_state = json.load(file)
        except FileNotFoundError:
            desired_state = {}
        try:
            yield desired_state
        except LeaveDesiredStateUnchanged:
            return
        write_json_atomically("desired_state.json", desired_state)


@app.post("/webhook")
async def webhook(request: Request):
    body = await request.body()
    verify_webhook_signature(
        body,
        request.headers.get(WEBHOOK_SIGNATURE_HEADER)
    )

    try:
        payload = json.loads(body)
    except ValueError:
        raise HTTPException(status_code=400, detail="Body must be JSON")

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Body must be a JSON object")

    application = payload.get("repository")
    version = payload.get("commit")
    image = payload.get("image")

    if (
        not isinstance(application, str) or not application
        or not isinstance(image, str) or not image
        or (version is not None and not isinstance(version, str))
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid deployment payload: repository and image are required"
        )

    with editing_desired_state() as desired_state:
        owner, target, previous_image = update_webhook_target(
            desired_state, application, image, version
        )

    record_log(
        application,
        "webhook_update",
        "success",
        f"Desired image changed from {previous_image} to {image}",
        user_id=owner
    )

    return {
        "status": "success",
        "message": "Desired state updated",
        "application": application,
        "user_id": owner,
        "desired": target
    }


def update_webhook_target(desired_state, application, image, version):
    """Point an existing application's desired entry at a new image.
    Raises HTTPException(404) (leaving the file unchanged) if unknown."""

    # The webhook only moves an existing application to a new image.
    # It never creates applications and never touches other entries,
    # so a push can't add apps without an owner or erase other users'
    # applications.
    owner = None
    target = None

    if "users" in desired_state:
        for user_id, user_data in desired_state["users"].items():
            applications = user_data.get("applications", {})
            if application in applications:
                owner = user_id
                target = applications[application]
                break
    elif application in desired_state.get("applications", {}):
        owner = "legacy-user"
        target = desired_state["applications"][application]

    if target is None:
        raise HTTPException(
            status_code=404,
            detail=f"Application {application} is not registered in DeployHub"
        )

    previous_image = target.get("image")
    target["image"] = image
    if version is not None:
        target["version"] = version

    return owner, dict(target), previous_image

def get_contract_path(work_dir):
    """
    Find the API contract inside the cloned repository.
    """

    possible_files = [
        "api-contract.json",
        "openapi.json",
        "swagger.json"
    ]

    for filename in possible_files:
        path = os.path.join(work_dir, filename)

        if os.path.exists(path):
            return path

    return None


def get_stored_contract_path(application):
    """
    Return the location where DeployHub stores
    the last successfully deployed API contract.
    """

    # Only the path; the folder is created when a baseline is stored, so
    # checks for apps that never stored one leave nothing behind.
    return os.path.join(
        "api_contracts",
        application,
        "previous.json"
    )


def analyze_api_contract(application, new_contract_path):
    """
    Compare the new API contract against the
    previously deployed contract.
    """

    result = {
        "status": "skipped",
        "breaking_changes": [],
        "non_breaking_changes": [],
        "added_endpoints": [],
        "message": ""
    }

    if not new_contract_path:
        result["message"] = (
            "No API contract found. "
            "API compatibility analysis skipped."
        )

        return result

    previous_contract_path = get_stored_contract_path(
        application
    )

    # First deployment / first contract
    if not os.path.exists(previous_contract_path):

        result["status"] = "baseline"

        result["message"] = (
            "No previous API contract found. "
            "Current contract will become the baseline."
        )

        return result

    try:

        with open(previous_contract_path, "r") as file:
            old_contract = json.load(file)

        with open(new_contract_path, "r") as file:
            new_contract = json.load(file)

        analysis = analyze_changes(
            old_contract,
            new_contract
        )

        result.update(analysis)

        if analysis["breaking_changes"]:

            result["status"] = "breaking"

            result["message"] = (
                "Breaking API changes detected. "
                "Deployment blocked."
            )

        else:

            result["status"] = "compatible"

            result["message"] = (
                "No breaking API changes detected."
            )

        return result

    except Exception as e:

        result["status"] = "error"

        result["message"] = (
            f"API contract analysis failed: {str(e)}"
        )

        return result


def store_api_contract(
    application,
    contract_path
):
    """
    Store the API contract only after
    successful deployment.
    """

    if not contract_path:
        return

    destination = get_stored_contract_path(
        application
    )

    os.makedirs(os.path.dirname(destination), exist_ok=True)

    shutil.copy2(
        contract_path,
        destination
    )

@app.post("/deploy-repository")
async def deploy_repository(
    request: Request,
    current_user: str = Depends(get_current_user)
):
    payload = await read_json_object(request)
    if payload is None:
        return bad_body_response()

    try:
        deployment_id = str(uuid.UUID(str(payload.get("deployment_id"))))
    except (ValueError, TypeError, AttributeError):
        deployment_id = str(uuid.uuid4())

    return await run_in_threadpool(
        run_deployment_with_context,
        payload,
        current_user,
        deployment_id
    )


def run_deployment_with_context(payload, current_user, deployment_id):
    user_token = DEPLOYMENT_USER.set(current_user)
    deployment_token = DEPLOYMENT_ID.set(deployment_id)
    application = payload.get("application") or "new application"
    try:
        result = deploy_repository_sync(payload, current_user)
        result.setdefault("deployment_id", deployment_id)
        record_log(
            application,
            "deployment_finished",
            result.get("status", "error"),
            result.get("message") or result.get("deployment", {}).get("reason") or "Deployment request finished"
        )
        return result
    except Exception as error:
        record_log(application, "deployment_finished", "error", str(error))
        raise
    finally:
        DEPLOYMENT_ID.reset(deployment_token)
        DEPLOYMENT_USER.reset(user_token)


# Docker container name rules, capped at 63 characters. Also keeps the
# name safe as a path component (api_contracts/<application>/).
APPLICATION_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
CANDIDATE_SUFFIX = "-candidate"

DEPLOYMENTS_IN_PROGRESS = set()
DEPLOYMENTS_IN_PROGRESS_LOCK = threading.Lock()


def validate_application_name(application):
    if not isinstance(application, str) or not APPLICATION_NAME_PATTERN.match(application):
        return (
            "Application name must start with a letter or digit and use only "
            "letters, digits, '.', '_' or '-' (max 63 characters)"
        )
    if application.endswith(CANDIDATE_SUFFIX):
        return (
            f"Application name must not end with '{CANDIDATE_SUFFIX}'; "
            "DeployHub uses that suffix for validation containers"
        )
    return None


def get_container_by_name(name):
    """Return the container with exactly this name.

    docker_client.containers.get() also accepts a container ID prefix,
    so an application named e.g. "54c0" could otherwise resolve to an
    unrelated container whose ID starts with 54c0. Raises
    docker.errors.NotFound unless the names match exactly.
    """
    container = docker_client.containers.get(name)
    if container.name != name:
        raise docker.errors.NotFound(f"No container named {name}")
    return container


def find_container_by_name(name):
    """Exact-name lookup; None when there is no such container."""
    try:
        return get_container_by_name(name)
    except docker.errors.NotFound:
        return None


def check_application_name_available(user_id, application):
    """Return an error message if user_id may not deploy this name.

    Container names are global on the Docker host while applications
    are owned per user, so a name already owned by another user, or used
    by a container DeployHub does not manage for this user, is refused
    instead of having its container replaced.
    """
    owner = get_application_user_id(application)

    if owner is not None and owner != user_id:
        return f"Application name '{application}' is already used by another account"

    if owner is None:
        for name in (application, application + CANDIDATE_SUFFIX):
            if find_container_by_name(name) is not None:
                return (
                    f"A container named '{name}' already exists on this host "
                    "and is not managed by your account; choose another name"
                )

    return None


def reserve_application_name(application):
    with DEPLOYMENTS_IN_PROGRESS_LOCK:
        if application in DEPLOYMENTS_IN_PROGRESS:
            return False
        DEPLOYMENTS_IN_PROGRESS.add(application)
        return True


def release_application_name(application):
    with DEPLOYMENTS_IN_PROGRESS_LOCK:
        DEPLOYMENTS_IN_PROGRESS.discard(application)
        DEPLOYMENT_PORTS.pop(application, None)


@contextmanager
def application_reservation(application):
    """Hold the per-name reservation for a block; yields False if busy."""
    acquired = reserve_application_name(application)
    try:
        yield acquired
    finally:
        if acquired:
            release_application_name(application)


def busy_response(application):
    return {
        "application": application,
        "status": "error",
        "message": f"Another operation on '{application}' is in progress; try again shortly"
    }


# Host ports handed out to applications, and ports picked by deployments
# that are still running (application -> port).
APPLICATION_PORTS = range(8000, 9000)
DEPLOYMENT_PORTS = {}


def host_port_is_free(port):
    """True if nothing on this machine is listening on the port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("0.0.0.0", port))
        except OSError:
            return False
    return True


def published_host_ports(container):
    ports = set()
    bindings = container.attrs["NetworkSettings"].get("Ports") or {}
    for items in bindings.values():
        for item in items or []:
            try:
                ports.add(int(item["HostPort"]))
            except (KeyError, TypeError, ValueError):
                pass
    return ports


def desired_application_ports():
    """[(user_id, application, port)] for every app in desired state."""
    try:
        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)
    except FileNotFoundError:
        return []

    entries = []
    for user_id, user_data in desired_state.get("users", {}).items():
        for name, config in user_data.get("applications", {}).items():
            if config.get("port"):
                entries.append((user_id, name, int(config["port"])))
    for name, config in desired_state.get("applications", {}).items():
        if config.get("port"):
            entries.append((None, name, int(config["port"])))
    return entries


def choose_application_port(user_id, application):
    """Pick the host port for a repository deployment.

    A redeploy keeps the app's current port unless another app also
    claims it. Otherwise the lowest port in APPLICATION_PORTS is used
    that no other app in desired state (running or stopped), no other
    container, no in-flight deployment and no other process uses.
    The choice is held in DEPLOYMENT_PORTS until the deployment ends.
    """
    own_names = {application, application + CANDIDATE_SUFFIX}

    with DEPLOYMENTS_IN_PROGRESS_LOCK:
        claimed = set()
        current_port = None

        for owner, name, port in desired_application_ports():
            if name == application and owner == user_id:
                current_port = port
            elif name != application:
                claimed.add(port)

        own_ports = set()
        for container in docker_client.containers.list():
            if container.name in own_names:
                own_ports |= published_host_ports(container)
            else:
                claimed |= published_host_ports(container)

        claimed |= {
            port for name, port in DEPLOYMENT_PORTS.items()
            if name != application
        }

        if (
            current_port is not None
            and current_port not in claimed
            and (current_port in own_ports or host_port_is_free(current_port))
        ):
            DEPLOYMENT_PORTS[application] = current_port
            return current_port

        for port in APPLICATION_PORTS:
            if port not in claimed and host_port_is_free(port):
                DEPLOYMENT_PORTS[application] = port
                return port

    return None


IMAGE_APP_LABEL = "deployhub.application"
IMAGE_OWNER_LABEL = "deployhub.owner"


def keep_images_per_application():
    try:
        return max(1, int(os.environ.get("DEPLOYHUB_KEEP_IMAGES", "3")))
    except ValueError:
        return 3


def protected_image_ids():
    """Image IDs that must never be removed: used by any container
    (running or stopped) or named as any application's desired image."""
    ids = set()

    for container in docker_client.containers.list(all=True):
        try:
            ids.add(container.image.id)
        except docker.errors.ImageNotFound:
            pass

    try:
        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)
    except FileNotFoundError:
        desired_state = {}

    configs = list(desired_state.get("applications", {}).values())
    for user_data in desired_state.get("users", {}).values():
        configs.extend(user_data.get("applications", {}).values())

    for config in configs:
        ref = config.get("image")
        if not ref:
            continue
        try:
            ids.add(docker_client.images.get(ref).id)
        except docker.errors.ImageNotFound:
            pass

    return ids


CREATED_PATTERN = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$"
)


def created_sort_key(created):
    """Seconds since the epoch for Docker's "Created" value.

    Docker reports RFC 3339 with up to nanosecond precision and trailing
    zeros trimmed ("...:22.5Z", "...:22.51Z"), which does not sort
    correctly as text. Unparseable values sort as oldest.
    """
    if isinstance(created, (int, float)):
        return float(created)
    match = CREATED_PATTERN.match(created or "")
    if not match:
        return 0.0
    base, fraction, offset = match.groups()
    offset = "+00:00" if offset == "Z" else offset
    try:
        seconds = datetime.fromisoformat(base + offset).timestamp()
    except ValueError:
        return 0.0
    return seconds + (float("0." + fraction) if fraction else 0.0)


def cleanup_application_images(application, keep=None):
    """Remove an application's old DeployHub-built images.

    Only images carrying the label deployhub.application=<application>
    are considered, newest first; the newest `keep` (default
    DEPLOYHUB_KEEP_IMAGES, 3) are kept, as is any image in use or named
    in desired state. Cleanup problems are logged and never fail the
    caller.
    """
    keep = keep_images_per_application() if keep is None else keep

    try:
        images = docker_client.images.list(
            filters={"label": f"{IMAGE_APP_LABEL}={application}"}
        )
        images.sort(key=lambda image: created_sort_key(image.attrs.get("Created")), reverse=True)
        protected = protected_image_ids()

        removed = []
        for image in images[keep:]:
            if image.id in protected:
                continue
            try:
                docker_client.images.remove(image.id)
            except docker.errors.APIError:
                continue  # in use by now, or already gone
            removed.extend(image.tags or [image.id])
    except Exception as error:
        record_log(application, "image_cleanup", "failed", str(error))
        return []

    if removed:
        record_log(
            application,
            "image_cleanup",
            "success",
            f"Removed {len(removed)} old image(s): {', '.join(removed)}"
        )
    return removed


PYTHON_ENTRY_FILES = ("app.py", "main.py", "server.py")


def generate_dockerfile(runtime, files):
    """Return (Dockerfile text, error message) for a cloned repository.

    files is the set of names at the repository root. Python dependencies
    come from requirements.txt, else pyproject.toml (pip install .), else
    Pipfile (pipenv; locked first when Pipfile.lock is missing); with none of them
    the install step is skipped. Node uses npm ci when a lockfile exists.
    """
    if runtime == "python":
        entry_file = next((name for name in PYTHON_ENTRY_FILES if name in files), None)
        if not entry_file:
            return None, (
                "Python entry file not found. "
                "Expected app.py, main.py or server.py"
            )

        if "requirements.txt" in files:
            install = "RUN pip install --no-cache-dir -r requirements.txt\n"
        elif "pyproject.toml" in files:
            install = "RUN pip install --no-cache-dir .\n"
        elif "Pipfile" in files:
            # pipenv only installs into the system interpreter from a
            # lockfile, so lock first when the repository has none.
            lock = "" if "Pipfile.lock" in files else " && pipenv lock"
            install = (
                "RUN pip install --no-cache-dir pipenv"
                f"{lock}"
                " && pipenv install --system --deploy"
                " && pip uninstall -y pipenv\n"
            )
        else:
            install = ""

        return (
            "FROM python:3.12-slim\n\n"
            "WORKDIR /app\n\n"
            "COPY . .\n\n"
            f"{install}\n"
            "EXPOSE 8000\n\n"
            f'CMD ["python", "{entry_file}"]\n'
        ), None

    if runtime == "node":
        if "package.json" not in files:
            return None, "package.json not found"

        install = "npm ci" if "package-lock.json" in files else "npm install"
        return (
            "FROM node:20-alpine\n\n"
            "WORKDIR /app\n\n"
            "COPY package*.json ./\n\n"
            f"RUN {install}\n\n"
            "COPY . .\n\n"
            "EXPOSE 8000\n\n"
            'CMD ["npm", "start"]\n'
        ), None

    return None, f"Unsupported runtime: {runtime}"


def deploy_repository_sync(payload, current_user):

    user_id = current_user

    repository = payload.get("repository")
    branch = payload.get("branch", "main")
    application = payload.get("application")
    runtime = payload.get("runtime", "auto")
    progress_application = application or "new application"

    record_log(
        progress_application,
        "deploy_validation",
        "started",
        "Checking repository, branch, and application settings",
        user_id=user_id
    )

    if not repository or not application:
        record_log(progress_application, "deploy_validation", "failed", "Repository and application name are required", user_id=user_id)
        return {
            "status": "error",
            "message": "Repository and application name are required"
        }

    # Basic GitHub repository validation
    if not re.match(
        r"^https://github\.com/[^/]+/[^/]+(\.git)?$",
        repository.rstrip("/")
    ):
        record_log(application, "deploy_validation", "failed", "Only public GitHub repository URLs are supported", user_id=user_id)
        return {
            "status": "error",
            "message": "Only public GitHub repository URLs are supported"
        }

    name_error = validate_application_name(application)
    if name_error:
        record_log(progress_application, "deploy_validation", "failed", name_error, user_id=user_id)
        return {"status": "error", "message": name_error}

    # One deployment per application name at a time; the ownership check
    # runs after reserving so two users can't claim a new name at once.
    if not reserve_application_name(application):
        message = f"A deployment of '{application}' is already in progress"
        record_log(application, "deploy_validation", "failed", message, user_id=user_id)
        return {"status": "error", "message": message}

    try:
        name_error = check_application_name_available(user_id, application)
        if name_error:
            record_log(application, "deploy_validation", "failed", name_error, user_id=user_id)
            return {"status": "error", "message": name_error}
        return deploy_reserved_repository(
            user_id, repository, branch, application, runtime
        )
    finally:
        release_application_name(application)


def deploy_reserved_repository(user_id, repository, branch, application, runtime):

    work_dir = tempfile.mkdtemp(
        prefix="deployhub-"
    )

    try:

        repo_url = repository.rstrip("/")

        if repo_url.endswith(".git"):
            repo_url = repo_url[:-4]

        print(
            f"DeployHub: cloning {repo_url} "
            f"branch={branch}"
        )

        # Clone repository
        record_log(application, "repository_clone", "started", f"Cloning {repo_url} ({branch})", user_id=user_id)
        clone_result = subprocess.run(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--branch",
                branch,
                repository,
                work_dir
            ],
            capture_output=True,
            text=True,
            timeout=120,
            # Never ask for credentials: a private or misspelled repository
            # must fail at once instead of prompting on the server's
            # terminal until the timeout.
            stdin=subprocess.DEVNULL,
            env=git_environment()
        )

        if clone_result.returncode != 0:

            record_log(application, "repository_clone", "failed", clone_result.stderr[-1000:] or "Repository clone failed", user_id=user_id)

            return {
                "status": "error",
                "message": "Unable to clone repository",
                "details": clone_result.stderr[-1000:]
            }

        record_log(application, "repository_clone", "success", "Repository cloned successfully", user_id=user_id)
        record_log(application, "deploy_validation", "success", "Deployment settings are valid", user_id=user_id)

        commit_sha = get_commit_sha(work_dir)


        # -------------------------------------------------
        # Automatic runtime detection
        # -------------------------------------------------

        record_log(application, "runtime_detection", "started", "Inspecting project files to select Python or Node.js", user_id=user_id)

        files = set(
            os.listdir(work_dir)
        )

        detected_runtime = runtime

        if runtime == "auto":

            if (
                "package.json" in files
                or "package-lock.json" in files
            ):
                detected_runtime = "node"

            elif (
                "requirements.txt" in files
                or "pyproject.toml" in files
                or "Pipfile" in files
            ):
                detected_runtime = "python"

            else:

                record_log(application, "runtime_detection", "failed", "Could not detect a Python or Node.js runtime", user_id=user_id)

                return {
                    "status": "error",
                    "message":
                        "Unable to automatically detect "
                        "Python or Node.js application"
                }

        if detected_runtime not in ("python", "node"):
            record_log(application, "runtime_detection", "failed", f"Unsupported runtime: {detected_runtime}", user_id=user_id)
            return {
                "status": "error",
                "message": f"Unsupported runtime: {detected_runtime}"
            }

        record_log(application, "runtime_detection", "success", f"Using {detected_runtime} runtime", user_id=user_id)


        # -------------------------------------------------
        # Python application
        # -------------------------------------------------

        dockerfile, dockerfile_error = generate_dockerfile(
            detected_runtime, files
        )

        if dockerfile_error:
            record_log(application, "runtime_detection", "failed", dockerfile_error, user_id=user_id)
            return {
                "status": "error",
                "message": dockerfile_error
            }


        # -------------------------------------------------
        # Generate Dockerfile automatically
        # -------------------------------------------------

        dockerfile_path = os.path.join(
            work_dir,
            "Dockerfile"
        )

        with open(
            dockerfile_path,
            "w"
        ) as file:

            file.write(dockerfile)

        # --------------------------------------------------
        # API COMPATIBILITY ANALYSIS
        # --------------------------------------------------

        api_contract_path = get_contract_path(
            work_dir
        )

        record_log(application, "api_compatibility", "started", "Checking the application's API compatibility", user_id=user_id)
        api_analysis = analyze_api_contract(
            application,
            api_contract_path
        )

        print(
            "DeployHub: API analysis:",
            api_analysis
        )

        # Block deployment if breaking API changes
        # are detected.

        if api_analysis["status"] == "breaking":

            record_log(application, "api_compatibility", "blocked", "Breaking API changes were detected", user_id=user_id)

            return {
                "status": "blocked",
                "message": (
                    "Deployment blocked because "
                    "breaking API changes were detected."
                ),
                "application": application,
                "runtime": detected_runtime,
                "api_analysis": api_analysis
            }

        # Do not deploy if analysis itself failed.
        # This keeps the safety gate meaningful.

        if api_analysis["status"] == "error":

            record_log(application, "api_compatibility", "failed", "API compatibility analysis failed", user_id=user_id)

            return {
                "status": "blocked",
                "message": (
                    "Deployment blocked because "
                    "API compatibility analysis failed."
                ),
                "application": application,
                "runtime": detected_runtime,
                "api_analysis": api_analysis
            }

        print(
            "DeployHub: API compatibility check passed"
        )

        record_log(application, "api_compatibility", "success", "No breaking API changes detected", user_id=user_id)

        # --------------------------------------------------
        # DOCKER BUILD
        # --------------------------------------------------

        print(
            "DeployHub: building Docker image"
        )

        print(
            f"DeployHub: detected runtime "
            f"{detected_runtime}"
        )

        print(
            "DeployHub: building Docker image"
        )


        # Safe Docker image tag
        safe_application = re.sub(
            r"[^a-zA-Z0-9_.-]",
            "-",
            application.lower()
        )

        # Every build gets its own tag so building a new release never
        # overwrites the image the running (previous) release uses.
        image_version = build_image_version(commit_sha)
        image_tag = (
            f"deployhub/{safe_application}:{image_version}"
        )

        record_log(application, "image_build", "started", f"Building container image {image_tag}", user_id=user_id)

        # -------------------------------------------------
        # Build Docker image
        # -------------------------------------------------

        build_command = [
            "docker", "build", "-t", image_tag,
            "--label", f"{IMAGE_APP_LABEL}={application}",
            "--label", f"{IMAGE_OWNER_LABEL}={user_id}",
            work_dir
        ]
        transient_registry_errors = (
            "deadlineexceeded",
            "i/o timeout",
            "tls handshake timeout",
            "temporary failure in name resolution",
            "connection reset by peer",
            "unexpected eof",
        )
        build_result = None

        for attempt in range(2):
            try:
                build_result = subprocess.run(
                    build_command,
                    capture_output=True,
                    text=True,
                    timeout=600
                )
            except subprocess.TimeoutExpired:
                details = "Docker build exceeded the 10-minute build limit."
                record_log(application, "image_build", "failed", details, user_id=user_id)
                return {
                    "status": "error",
                    "message": "Docker image build timed out",
                    "details": details
                }

            if build_result.returncode == 0:
                break

            output = f"{build_result.stdout or ''}\n{build_result.stderr or ''}"
            is_transient_registry_error = any(
                marker.lower() in output.lower()
                for marker in transient_registry_errors
            )
            if attempt == 0 and is_transient_registry_error:
                record_log(
                    application,
                    "image_build",
                    "retrying",
                    "A transient registry/network error occurred; retrying the image build once.",
                    user_id=user_id
                )
                time.sleep(2)
                continue
            break

        if build_result.returncode != 0:
            details = (build_result.stderr or build_result.stdout or "Docker image build failed")[-2000:]
            record_log(application, "image_build", "failed", details, user_id=user_id)
            return {
                "status": "error",
                "message": "Docker image build failed",
                "details": details
            }


        print(
            f"DeployHub: image built {image_tag}"
        )

        record_log(application, "image_build", "success", f"Container image {image_tag} is ready", user_id=user_id)


        # -------------------------------------------------
        # Choose the application's host port
        # -------------------------------------------------

        port = choose_application_port(user_id, application)

        if port is None:
            message = (
                f"No free host port in {APPLICATION_PORTS.start}-"
                f"{APPLICATION_PORTS.stop - 1}"
            )
            record_log(application, "container_deployment", "failed", message, user_id=user_id)
            return {"status": "error", "message": message}


        # -------------------------------------------------
        # Deploy using existing deployment engine
        # -------------------------------------------------

        # Remember the release that is currently running so the
        # deployment engine can restore it if the new one fails.
        previous_image = None
        previous_config = None

        try:
            running_container = get_container_by_name(application)
            previous_image = get_container_image_ref(running_container)
            previous_config = get_container_config(running_container)
        except docker.errors.NotFound:
            pass

        record_log(application, "container_deployment", "started", "Starting candidate container and running health checks", user_id=user_id)
        result = deploy_container(
            application,
            image_tag,
            previous_image=previous_image,
            config={
                "port": port,
                "environment": {
                    "APP_ENV": "production",
                    "APP_NAME": application
                }
            },
            previous_config=previous_config
        )


        if result.get("status") != "healthy":

            # The running release (if any) is in use and therefore kept;
            # failed builds beyond the limit are removed.
            cleanup_application_images(application)

            record_log(application, "container_deployment", "failed", result.get("reason") or "Container deployment failed", user_id=user_id)

            return {
                "status": "failed",
                "message": result.get("reason") or f"Deployment ended with status: {result.get('status', 'unknown')}",
                "application": application,
                "runtime": detected_runtime,
                "deployment": result
            }

        if result.get("status") == "healthy":
            record_log(application, "container_deployment", "success", "Application is healthy and serving traffic", user_id=user_id)
        else:
            record_log(application, "container_deployment", "failed", result.get("reason") or "Deployment did not reach a healthy state", user_id=user_id)

        # Store the API contract only after
        # successful deployment.

        if (
            result.get("status") == "healthy"
            and api_contract_path
        ):

            store_api_contract(
                application,
                api_contract_path
            )

            print(
                "DeployHub: API contract stored"
            )

        # -------------------------------------------------
        # Update desired state
        # -------------------------------------------------

        with editing_desired_state() as desired_state:

            # Add the user-based section without discarding anything already
            # in the file (older files keep a top-level "applications" map).
            desired_state.setdefault("users", {})
            desired_state["users"].setdefault(user_id, {}).setdefault(
                "applications", {}
            )

            desired_state["users"][user_id]["applications"][
                application
            ] = {

                "version": image_version,

                "commit": commit_sha,

                "image": image_tag,

                "port": port,

                "environment": {
                    "APP_ENV": "production",
                    "APP_NAME": application
                },

                "repository": repository,

                "branch": branch,

                "runtime": detected_runtime,

                "desired_status": "running"
            }



        # After desired state names the new image, older builds beyond
        # the limit are no longer needed.
        cleanup_application_images(application)


        return {

            "status": "success",

            "message":
                "Application deployed successfully",

            "application": application,

            "repository": repository,

            "branch": branch,

            "runtime": detected_runtime,

            "image": image_tag,

            "port": port,

            "url":
                f"http://localhost:{port}",

            "api_analysis": api_analysis,

            "deployment": result
        }


    except subprocess.TimeoutExpired:

        return {
            "status": "error",
            "message":
                "Deployment operation timed out"
        }


    except Exception as e:

        return {
            "status": "error",
            "message": str(e)
        }


    finally:

        # Remove temporary cloned repository
        shutil.rmtree(
            work_dir,
            ignore_errors=True
        )

def health_check(url, retries=10, delay=2):
    for attempt in range(retries):
        try:
            response = requests.get(url, timeout=2)

            if response.status_code == 200:
                data = response.json()

                if data.get("status") == "healthy":
                    return True

        except requests.exceptions.RequestException:
            pass

        time.sleep(delay)

    return False

def get_application_user_id(application):

    try:
        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)

    except FileNotFoundError:
        return None

    users = desired_state.get("users", {})

    for user_id, user_data in users.items():

        applications = user_data.get("applications", {})

        if application in applications:
            return user_id

    return None

def record_release(
    application,
    version,
    image,
    status,
    reason=None,
    user_id=None
):
    history_file = "deployment_history.json"
    if user_id is None:
        user_id = get_application_user_id(application) or DEPLOYMENT_USER.get()

    try:
        with open(history_file, "r") as file:
            history = json.load(file)

    except FileNotFoundError:
        history = {
            "releases": []
        }

    release = {
        "user_id": user_id,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "application": application,
        "version": version,
        "image": image,
        "status": status,
        "reason": reason
    }
    if DEPLOYMENT_ID.get():
        release["deployment_id"] = DEPLOYMENT_ID.get()

    history["releases"].insert(0, release)

    with open(history_file, "w") as file:
        json.dump(history, file, indent=2)

def record_log(
    application,
    event,
    status,
    message=None,
    user_id=None
):
    log_file = "deployment_logs.json"

    if user_id is None:
        user_id = get_application_user_id(application) or DEPLOYMENT_USER.get()

    log = {
        "user_id": user_id,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "application": application,
        "event": event,
        "status": status,
        "message": message
    }
    if DEPLOYMENT_ID.get():
        log["deployment_id"] = DEPLOYMENT_ID.get()

    with LOG_LOCK:
        try:
            with open(log_file, "r") as file:
                logs = json.load(file)
        except FileNotFoundError:
            logs = {"logs": []}

        logs.setdefault("logs", []).insert(0, log)
        with open(log_file, "w") as file:
            json.dump(logs, file, indent=2)

def get_application_port(application, config=None):
    if config and config.get("port"):
        return int(config["port"])

    ports = {
        "python-test-app": 8000,
        "node-test-app": 8001
    }

    return ports.get(application, 8000)

def get_container_config(container):
    environment = {}

    for item in container.attrs["Config"].get("Env", []):
        if "=" in item:
            key, value = item.split("=", 1)

            # Ignore standard image variables.
            if key not in [
                "PATH",
                "LANG",
                "GPG_KEY",
                "PYTHON_VERSION",
                "PYTHON_SHA256",
                "NODE_VERSION",
                "YARN_VERSION"
            ]:
                environment[key] = value

    port = 8000

    ports = container.attrs["NetworkSettings"].get("Ports", {})
    port_bindings = ports.get("8000/tcp")

    if port_bindings:
        port = int(port_bindings[0]["HostPort"])

    return {
        "port": port,
        "environment": environment
    }

def get_container_image_ref(container):
    """Reference that starts exactly the image this container runs.

    Falls back to the image ID when the tag has been removed or moved
    to a newer build, so rollback still targets the old image.
    """
    if container.image.tags:
        return container.image.tags[0]
    return container.image.id

def git_environment():
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    return env


def get_commit_sha(work_dir):
    try:
        result = subprocess.run(
            ["git", "-C", work_dir, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30
        )
    except (subprocess.TimeoutExpired, OSError):
        return ""
    if result.returncode != 0:
        return ""
    return result.stdout.strip()

def build_image_version(commit_sha):
    """Unique, readable image tag: <commit>-<UTC build time>-<random>.

    The random suffix keeps two builds of the same commit in the same
    second from sharing (and overwriting) a tag.
    """
    build_time = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    suffix = secrets.token_hex(3)
    if commit_sha:
        return f"{commit_sha[:12]}-{build_time}-{suffix}"
    return f"{build_time}-{suffix}"

def deploy_container(
    application,
    image,
    previous_image=None,
    config=None,
    previous_config=None
):
    config = config or {}
    previous_config = previous_config or config

    port = get_application_port(application, config)
    environment = config.get("environment", {})

    previous_port = get_application_port(
        application,
        previous_config
    )
    previous_environment = previous_config.get(
        "environment",
        {}
    )

    record_log(
        application,
        "deployment_started",
        "started",
        f"Deploying image {image}"
    )

    # -------------------------------------------------
    # 1. Make sure the new image is available
    # -------------------------------------------------

    try:
        docker_client.images.get(image)

        print(f"Image already exists locally: {image}")

        record_log(
            application,
            "image_ready",
            "success",
            f"Image available locally: {image}"
        )

    except docker.errors.ImageNotFound:

        print(f"Image not found locally. Pulling: {image}")

        record_log(
            application,
            "image_pull",
            "started",
            f"Pulling image {image}"
        )

        try:
            docker_client.images.pull(image)

            record_log(
                application,
                "image_pull",
                "success",
                f"Successfully pulled {image}"
            )

        except Exception as e:

            record_log(
                application,
                "image_pull",
                "failed",
                str(e)
            )

            return {
                "container": application,
                "image": image,
                "port": port,
                "environment": environment,
                "status": "failed",
                "reason": f"Image pull failed: {str(e)}"
            }

    # -------------------------------------------------
    # 2. Find existing container
    # -------------------------------------------------

    old_container = None

    try:
        old_container = get_container_by_name(application)

    except docker.errors.NotFound:
        old_container = None

    # -------------------------------------------------
    # 3. Start temporary candidate container
    # -------------------------------------------------

    candidate_name = f"{application}-candidate"

    try:
        old_candidate = get_container_by_name(candidate_name)
        old_candidate.remove(force=True)

    except docker.errors.NotFound:
        pass

    print(f"Starting candidate container: {candidate_name}")

    record_log(
        application,
        "candidate_start",
        "started",
        f"Starting validation container {candidate_name}"
    )

    try:

        candidate_container = docker_client.containers.run(
            image,
            name=candidate_name,
            ports={"8000/tcp": None},
            environment=environment,
            detach=True
        )

    except Exception as e:

        record_log(
            application,
            "candidate_start",
            "failed",
            str(e)
        )

        return {
            "container": application,
            "image": image,
            "port": port,
            "environment": environment,
            "status": "failed",
            "reason": f"Candidate container failed to start: {str(e)}"
        }

    record_log(
        application,
        "candidate_start",
        "success",
        "Validation container started"
    )

    # -------------------------------------------------
    # 4. Find temporary host port
    # -------------------------------------------------

    candidate_container.reload()

    candidate_ports = (
        candidate_container.attrs["NetworkSettings"]
        .get("Ports", {})
    )

    candidate_binding = candidate_ports.get("8000/tcp")

    if not candidate_binding:

        candidate_container.remove(force=True)

        record_log(
            application,
            "candidate_port",
            "failed",
            "Could not determine candidate host port"
        )

        return {
            "container": application,
            "image": image,
            "port": port,
            "environment": environment,
            "status": "failed",
            "reason": "Candidate host port unavailable"
        }

    candidate_port = int(candidate_binding[0]["HostPort"])

    candidate_health_url = (
        f"http://localhost:{candidate_port}/health"
    )

    print(
        f"Checking candidate health on port {candidate_port}"
    )

    record_log(
        application,
        "health_check",
        "started",
        f"Checking candidate on {candidate_health_url}"
    )

    candidate_healthy = health_check(
        candidate_health_url
    )

    # -------------------------------------------------
    # 5. Candidate failed
    # -------------------------------------------------

    if not candidate_healthy:

        print("Candidate deployment failed health check")

        record_log(
            application,
            "health_check",
            "failed",
            "Candidate deployment failed health check"
        )

        candidate_container.stop()
        candidate_container.remove()

        record_release(
            application,
            image.split(":")[-1],
            image,
            "failed",
            "Candidate deployment failed health check"
        )

        record_log(
            application,
            "deployment_failed",
            "failed",
            "Existing healthy release preserved"
        )

        return {
            "container": application,
            "image": image,
            "port": port,
            "environment": environment,
            "status": "failed",
            "reason": "Health check failed; previous release preserved"
        }

    # -------------------------------------------------
    # 6. Candidate is healthy
    # -------------------------------------------------

    record_log(
        application,
        "health_check",
        "success",
        "Candidate application is healthy"
    )

    print("Candidate is healthy")

    # Candidate is only a validation container.
    candidate_container.stop()
    candidate_container.remove()

    # -------------------------------------------------
    # 7. Stop previous production container
    # -------------------------------------------------

    if old_container:

        print(f"Stopping old container: {application}")

        old_container.stop()

        print(f"Removing old container: {application}")

        old_container.remove()

    # -------------------------------------------------
    # 8. Start new production container
    # -------------------------------------------------

    print(
        f"Starting production container with image: {image}"
    )

    print(
        f"Using host port: {port}"
    )

    record_log(
        application,
        "container_started",
        "started",
        f"Starting production container {application}"
    )

    try:

        new_container = docker_client.containers.run(
            image,
            name=application,
            ports={"8000/tcp": port},
            environment=environment,
            detach=True
        )

    except Exception as e:

        record_log(
            application,
            "container_started",
            "failed",
            str(e)
        )

        # -------------------------------------------------
        # Attempt rollback
        # -------------------------------------------------

        if previous_image:

            print(
                f"Production start failed. Rolling back to: "
                f"{previous_image}"
            )

            record_log(
                application,
                "rollback_started",
                "started",
                f"Rolling back to {previous_image}"
            )

            try:

                rollback_container = docker_client.containers.run(
                    previous_image,
                    name=application,
                    ports={"8000/tcp": previous_port},
                    environment=previous_environment,
                    detach=True
                )

                rollback_health_url = (
                    f"http://localhost:{previous_port}/health"
                )

                rollback_healthy = health_check(
                    rollback_health_url
                )

                if rollback_healthy:

                    record_log(
                        application,
                        "rollback_completed",
                        "success",
                        f"Rollback successful to {previous_image}"
                    )

                    record_release(
                        application,
                        previous_image.split(":")[-1],
                        previous_image,
                        "rolled_back",
                        "New deployment failed to start"
                    )

                    return {
                        "container": rollback_container.name,
                        "image": previous_image,
                        "port": previous_port,
                        "environment": previous_environment,
                        "status": "rolled_back",
                        "reason": (
                            f"New release failed to start ({e}); "
                            f"rolled back to {previous_image}"
                        )
                    }

                record_log(
                    application,
                    "rollback_failed",
                    "failed",
                    "Previous release also failed health check"
                )

                rollback_container.stop()
                rollback_container.remove()

            except Exception as rollback_error:

                record_log(
                    application,
                    "rollback_failed",
                    "failed",
                    str(rollback_error)
                )

        return {
            "container": application,
            "image": image,
            "port": port,
            "environment": environment,
            "status": "failed",
            "reason": (
                f"New release failed to start ({e}); "
                + (
                    f"rollback to {previous_image} also failed"
                    if previous_image
                    else "no previous release to restore"
                )
            )
        }

    record_log(
        application,
        "container_started",
        "success",
        "Production container started"
    )

    # -------------------------------------------------
    # 9. Final production health check
    # -------------------------------------------------

    health_url = f"http://localhost:{port}/health"

    print("Checking production application health...")

    final_healthy = health_check(
        health_url
    )

    if final_healthy:

        record_log(
            application,
            "health_check",
            "success",
            "Production application is healthy"
        )

        record_log(
            application,
            "deployment_completed",
            "success",
            "Deployment completed successfully"
        )

        record_release(
            application,
            image.split(":")[-1],
            image,
            "healthy"
        )

        return {
            "container": new_container.name,
            "image": image,
            "port": port,
            "environment": environment,
            "status": "healthy"
        }

    # -------------------------------------------------
    # 10. Final production health check failed
    # -------------------------------------------------

    print("Production deployment failed health check")

    record_log(
        application,
        "health_check",
        "failed",
        "Production deployment failed health check"
    )

    new_container.stop()
    new_container.remove()

    record_release(
        application,
        image.split(":")[-1],
        image,
        "failed",
        "Production health check failed"
    )

    # -------------------------------------------------
    # 11. Rollback
    # -------------------------------------------------

    if previous_image:

        print(
            f"Rolling back to: {previous_image}"
        )

        record_log(
            application,
            "rollback_started",
            "started",
            f"Rolling back to {previous_image}"
        )

        try:

            rollback_container = docker_client.containers.run(
                previous_image,
                name=application,
                ports={"8000/tcp": previous_port},
                environment=previous_environment,
                detach=True
            )

            rollback_health_url = (
                f"http://localhost:{previous_port}/health"
            )

            rollback_healthy = health_check(
                rollback_health_url
            )

            if rollback_healthy:

                record_log(
                    application,
                    "rollback_completed",
                    "success",
                    f"Rollback successful to {previous_image}"
                )

                record_release(
                    application,
                    previous_image.split(":")[-1],
                    previous_image,
                    "rolled_back",
                    "New deployment failed health check"
                )

                return {
                    "container": rollback_container.name,
                    "image": previous_image,
                    "port": previous_port,
                    "environment": previous_environment,
                    "status": "rolled_back",
                    "reason": (
                        "New release failed production health check; "
                        f"rolled back to {previous_image}"
                    )
                }

            record_log(
                application,
                "rollback_failed",
                "failed",
                "Previous release also failed health check"
            )

            rollback_container.stop()
            rollback_container.remove()

        except Exception as rollback_error:

            record_log(
                application,
                "rollback_failed",
                "failed",
                str(rollback_error)
            )

    return {
        "container": application,
        "image": image,
        "port": port,
        "environment": environment,
        "status": "failed",
        "reason": (
            "New release failed production health check; "
            + (
                f"rollback to {previous_image} also failed"
                if previous_image
                else "no previous release to restore"
            )
        )
    }

@app.post("/deploy-test")
def deploy_test(admin_user: str = Depends(require_admin)):
    """Admin-only demo deploy of python-test-app:1.0.

    It replaces the python-test-app container, so it keeps the running
    image as the rollback target and is recorded in the admin audit.
    """
    application = "python-test-app"
    previous_image = None
    previous_config = None

    try:
        container = get_container_by_name(application)
        previous_image = get_container_image_ref(container)
        previous_config = get_container_config(container)
    except docker.errors.NotFound:
        pass

    result = deploy_container(
        application,
        "python-test-app:1.0",
        previous_image=previous_image,
        previous_config=previous_config
    )

    record_admin_audit(
        admin_user,
        "deploy_test",
        application,
        get_application_user_id(application),
        result.get("status")
    )

    return result

@app.get("/reconcile/{application}")
def reconcile(
    application: str,
    current_user: str = Depends(get_current_user)
):
    config = get_user_application(current_user, application)

    if not reserve_application_name(application):
        return {
            "status": "error",
            "message": f"A deployment of '{application}' is already in progress"
        }

    try:
        result = reconcile_application(current_user, application, config)
    finally:
        release_application_name(application)

    if result["status"] in ("deployed", "in_sync", "stopped"):
        RECONCILE_BACKOFF.pop(application, None)

    return {
        "status": "completed",
        "applications": [result]
    }

@app.post("/applications/{application}/stop")
def stop_application(application: str, current_user: str = Depends(get_current_user)):
    with application_reservation(application) as acquired:
        if not acquired:
            return busy_response(application)
        return stop_reserved_application(application, current_user)


def stop_reserved_application(application, current_user):
    try:
        get_user_application(current_user, application)

        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)

        # Check whether the application belongs to a user
        user_id = None

        if "users" in desired_state:

            for current_user, user_data in desired_state["users"].items():

                applications = user_data.get(
                    "applications",
                    {}
                )

                if application in applications:
                    user_id = current_user
                    break

        # Existing old-format support
        else:

            if application in desired_state.get(
                "applications",
                {}
            ):
                user_id = "legacy-user"

        if user_id is None:

            return {
                "application": application,
                "status": "error",
                "message": "Application not found"
            }

        # Record the intent first so automatic reconciliation
        # never restarts an application its owner stopped.
        set_desired_status(user_id, application, "stopped")

        container = get_container_by_name(
            application
        )

        container.stop()

        record_log(
            application,
            "application_stopped",
            "success",
            "Application stopped by user",
            user_id=user_id
        )

        return {
            "application": application,
            "user_id": user_id,
            "status": "stopped"
        }

    except docker.errors.NotFound:

        return {
            "application": application,
            "status": "error",
            "message": "Application container not found"
        }

    except Exception as e:

        return {
            "application": application,
            "status": "error",
            "message": str(e)
        }

@app.post("/applications/{application}/start")
def start_application(
    application: str,
    current_user: str = Depends(get_current_user)
):
    with application_reservation(application) as acquired:
        if not acquired:
            return busy_response(application)
        return start_reserved_application(application, current_user)


def start_reserved_application(application, current_user):

    try:
        get_user_application(current_user, application)
        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)

        # Check whether the application belongs to a user
        user_id = None

        if "users" in desired_state:

            for current_user, user_data in desired_state["users"].items():

                applications = user_data.get(
                    "applications",
                    {}
                )

                if application in applications:
                    user_id = current_user
                    break

        # Existing old-format support
        else:

            if application in desired_state.get(
                "applications",
                {}
            ):
                user_id = "legacy-user"

        if user_id is None:

            return {
                "application": application,
                "status": "error",
                "message": "Application not found"
            }

        # If the container is missing, automatic reconciliation
        # recreates it from the desired image.
        set_desired_status(user_id, application, "running")

        container = get_container_by_name(
            application
        )

        container.start()

        record_log(
            application,
            "application_started",
            "success",
            "Application started by user",
            user_id=user_id
        )

        return {
            "application": application,
            "user_id": user_id,
            "status": "started"
        }

    except docker.errors.NotFound:

        return {
            "application": application,
            "status": "error",
            "message": "Application container not found"
        }

    except Exception as e:

        return {
            "application": application,
            "status": "error",
            "message": str(e)
        }

@app.post("/applications/{application}/restart")
def restart_application(
    application: str,
    current_user: str = Depends(get_current_user)
):
    with application_reservation(application) as acquired:
        if not acquired:
            return busy_response(application)
        return restart_reserved_application(application, current_user)


def restart_reserved_application(application, current_user):

    try:
        get_user_application(current_user, application)

        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)

        # ---------------------------------------------
        # Find application in user-based state
        # ---------------------------------------------

        config = None
        user_id = None

        if "users" in desired_state:

            for current_user, user_data in desired_state["users"].items():

                applications = user_data.get(
                    "applications",
                    {}
                )

                if application in applications:

                    config = applications[application]
                    user_id = current_user
                    break

        # ---------------------------------------------
        # Support old format
        # ---------------------------------------------

        else:

            config = desired_state.get(
                "applications",
                {}
            ).get(application)

        if not config:

            return {
                "application": application,
                "status": "error",
                "message": "Application configuration not found"
            }

        image = config.get("image")

        if not image:

            return {
                "application": application,
                "status": "error",
                "message": "Application image not found"
            }

        # Keep the current container running until a fresh candidate
        # of the desired image has passed its health check;
        # deploy_container only replaces it after that, and rolls back
        # to it if the replacement fails.
        previous_image = None
        previous_config = None

        try:
            container = get_container_by_name(application)
            previous_image = get_container_image_ref(container)
            previous_config = get_container_config(container)
        except docker.errors.NotFound:
            pass

        deployment = deploy_container(
            application,
            image,
            previous_image=previous_image,
            config=config,
            previous_config=previous_config
        )

        if deployment.get("status") != "healthy":
            return {
                "application": application,
                "user_id": user_id,
                "status": "error",
                "message": deployment.get("reason")
                or f"Restart ended with status: {deployment.get('status')}",
                "deployment": deployment
            }

        set_desired_status(user_id, application, "running")

        return {
            "application": application,
            "user_id": user_id,
            "status": "restarted",
            "deployment": deployment
        }

    except docker.errors.NotFound:

        return {
            "application": application,
            "status": "error",
            "message": "Application container not found"
        }

    except Exception as e:

        return {
            "application": application,
            "status": "error",
            "message": str(e)
        }

@app.delete("/applications/{application}")
def delete_application(
    application: str,
    current_user: str = Depends(get_current_user)
):

    try:
        get_user_application(current_user, application)
    except Exception as e:
        return {
            "application": application,
            "status": "error",
            "message": str(e)
        }

    with application_reservation(application) as acquired:
        if not acquired:
            return busy_response(application)
        return delete_reserved_application(application)


def delete_reserved_application(application):

    try:
        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)

        user_id = None

        # ---------------------------------------------
        # Find application under a user
        # ---------------------------------------------

        if "users" in desired_state:

            for current_user, user_data in desired_state["users"].items():

                applications = user_data.get(
                    "applications",
                    {}
                )

                if application in applications:
                    user_id = current_user
                    break

        # ---------------------------------------------
        # Support old format
        # ---------------------------------------------

        else:

            if application in desired_state.get(
                "applications",
                {}
            ):
                user_id = "legacy-user"

        if user_id is None:

            return {
                "application": application,
                "status": "error",
                "message": "Application not found"
            }

        # ---------------------------------------------
        # Remove Docker container
        # ---------------------------------------------

        try:

            container = get_container_by_name(
                application
            )

            container.stop()
            container.remove()

        except docker.errors.NotFound:
            pass

        # ---------------------------------------------
        # Remove application from desired state
        # ---------------------------------------------

        with editing_desired_state() as current:
            if "users" in current:
                current["users"].get(user_id, {}).get(
                    "applications", {}
                ).pop(application, None)
            else:
                current.get("applications", {}).pop(application, None)

        # Remove the app's images and API baseline, so a later app
        # with the same name starts fresh (and is not gated by the
        # previous owner's API contract).
        removed_images = cleanup_application_images(application, keep=0)
        shutil.rmtree(
            os.path.join("api_contracts", application),
            ignore_errors=True
        )

        return {
            "application": application,
            "user_id": user_id,
            "status": "deleted",
            "removed_images": removed_images
        }

    except Exception as e:

        return {
            "application": application,
            "status": "error",
            "message": str(e)
        }

@app.get("/docker-state")
def docker_state(admin_user: str = Depends(require_admin)):
    # Lists every container on the host, not just DeployHub apps,
    # so only admins may see it.

    containers = docker_client.containers.list()

    result = []

    for container in containers:

        result.append({
            "name": container.name,
            "image": container.image.tags,
            "status": container.status
        })

    return {
        "running_containers": result
    }
@app.get("/status")
def status(current_user: str = Depends(get_current_user)):

    try:
        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)

    except FileNotFoundError:
        desired_state = {}

    results = []

    # =============================================
    # NEW USER-BASED FORMAT
    # =============================================

    if "users" in desired_state:

        user_data = desired_state["users"].get(
            current_user
        )

        if not user_data:
            return {
                "user_id": current_user,
                "applications": []
            }

        applications = user_data.get(
            "applications",
            {}
        )

        for application, config in applications.items():

            desired_image = config.get("image")
            desired_version = config.get("version")

            actual_image = None
            container_status = "not_running"
            health = "unknown"

            try:

                container = get_container_by_name(
                    application
                )

                container_status = container.status

                if container.image.tags:
                    actual_image = container.image.tags[0]

            except docker.errors.NotFound:
                pass

            if container_status == "running":

                try:

                    port = get_application_port(
                        application,
                        config
                    )

                    response = requests.get(
                        f"http://localhost:{port}/health",
                        timeout=2
                    )

                    if response.status_code == 200:

                        data = response.json()

                        health = data.get(
                            "status",
                            "unknown"
                        )

                except requests.exceptions.RequestException:

                    health = "unhealthy"

            results.append({

                "user_id": current_user,

                "application": application,

                "desired_version":
                    desired_version,

                "desired_image":
                    desired_image,

                "actual_image":
                    actual_image,

                "container_status":
                    container_status,

                "health":
                    health,

                "url":
                    f"http://localhost:{get_application_port(application, config)}",

                "in_sync":
                    (
                        desired_image == actual_image
                        and actual_image is not None
                    )
            })

        return {
            "user_id": current_user,
            "applications": results
        }

    # =============================================
    # OLD FORMAT
    # =============================================

    return {
        "user_id": current_user,
        "applications": []
    }


@app.get("/admin/applications")
def admin_applications(admin_user: str = Depends(require_admin)):
    try:
        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)
    except FileNotFoundError:
        desired_state = {"users": {}}

    applications = []
    for owner, user_data in desired_state.get("users", {}).items():
        for name, config in user_data.get("applications", {}).items():
            container_status = "not_running"
            actual_image = None
            health = "unknown"
            try:
                container = get_container_by_name(name)
                container_status = container.status
                actual_image = container.image.tags[0] if container.image.tags else None
            except docker.errors.NotFound:
                pass
            if container_status == "running":
                try:
                    response = requests.get(
                        f"http://localhost:{get_application_port(name, config)}/health", timeout=2
                    )
                    if response.status_code == 200:
                        health = response.json().get("status", "unknown")
                    else:
                        health = "unhealthy"
                except (requests.exceptions.RequestException, ValueError):
                    health = "unhealthy"
            applications.append({
                "user_id": owner,
                "application": name,
                "status": container_status,
                "health": health,
                "version": config.get("version"),
                "image": config.get("image"),
                "actual_image": actual_image,
            })
    return {"applications": applications}


@app.post("/admin/applications/{application}/stop")
def admin_stop_application(application: str, admin_user: str = Depends(require_admin)):
    with application_reservation(application) as acquired:
        if not acquired:
            raise HTTPException(
                status_code=409,
                detail=f"Another operation on '{application}' is in progress"
            )
        return admin_stop_reserved_application(application, admin_user)


def admin_stop_reserved_application(application, admin_user):
    owner = None
    try:
        with open("desired_state.json", "r") as file:
            desired_state = json.load(file)
        for user_id, user_data in desired_state.get("users", {}).items():
            if application in user_data.get("applications", {}):
                owner = user_id
                break
        if owner is None:
            record_admin_audit(admin_user, "stop", application, None, "not_found")
            raise HTTPException(status_code=404, detail="Application not found")
        set_desired_status(owner, application, "stopped")
        container = get_container_by_name(application)
        container.stop()
        record_log(
            application,
            "application_stopped",
            "success",
            f"Application stopped by admin {admin_user}",
            user_id=owner
        )
        record_admin_audit(admin_user, "stop", application, owner, "stopped")
        return {"application": application, "user_id": owner, "status": "stopped"}
    except docker.errors.NotFound:
        record_admin_audit(admin_user, "stop", application, owner, "container_not_found")
        raise HTTPException(status_code=404, detail="Application container not found")


@app.get("/admin/audit")
def admin_audit(admin_user: str = Depends(require_admin)):
    try:
        with open("admin_audit.json", "r") as file:
            return json.load(file)
    except FileNotFoundError:
        return {"events": []}

@app.get("/logs")
def get_logs(
    current_user: str = Depends(get_current_user)
):
    try:
        with LOG_LOCK:
            with open("deployment_logs.json", "r") as file:
                data = json.load(file)

        logs = data.get("logs", [])

        user_logs = [
            log for log in logs
            if log.get("user_id") == current_user
        ]

        return {
            "logs": user_logs
        }

    except FileNotFoundError:
        return {
            "logs": []
        }


@app.get("/deployments/{deployment_id}/progress")
def deployment_progress(
    deployment_id: str,
    current_user: str = Depends(get_current_user)
):
    try:
        with LOG_LOCK:
            with open("deployment_logs.json", "r") as file:
                all_logs = json.load(file).get("logs", [])
    except FileNotFoundError:
        all_logs = []

    events = [
        log for log in all_logs
        if log.get("user_id") == current_user
        and log.get("deployment_id") == deployment_id
    ]
    # Logs are stored newest-first; the progress renderer consumes chronological events.
    events.reverse()
    finished = next(
        (event for event in reversed(events) if event.get("event") == "deployment_finished"),
        None
    )
    return {
        "deployment_id": deployment_id,
        "events": events,
        "complete": finished is not None,
        "result": finished.get("status") if finished else None
    }

@app.get("/history")
def history(
    current_user: str = Depends(get_current_user)
):
    try:
        with open("deployment_history.json", "r") as file:
            data = json.load(file)

        releases = data.get("releases", [])

        user_releases = [
            release for release in releases
            if release.get("user_id") == current_user
        ]

        return {
            "releases": user_releases
        }

    except FileNotFoundError:
        return {
            "releases": []
        }

reconciler_thread = threading.Thread(
    target=reconciliation_loop,
    daemon=True
)

reconciler_thread.start()
