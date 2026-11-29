"""Test fixtures for the DeployHub controller.

The controller module connects to Docker and starts the background
reconciliation thread at import time, so both are stubbed before the
import. Every test runs in a temporary working directory, so the real
users.json / desired_state.json / logs are never read or written.
"""

import hashlib
import os
import subprocess
import sys
import threading
from pathlib import Path
from unittest import mock

import docker
import pytest

CONTROLLER_DIR = Path(__file__).resolve().parents[1]
if str(CONTROLLER_DIR) not in sys.path:
    sys.path.insert(0, str(CONTROLLER_DIR))

os.environ.setdefault("DEPLOYHUB_SECRET_KEY", "test-only-secret-" + "x" * 32)

with mock.patch("docker.from_env", return_value=mock.MagicMock()), \
        mock.patch.object(threading.Thread, "start"):
    import main  # noqa: E402


# ---------------------------------------------------------------------------
# Minimal in-memory Docker engine
# ---------------------------------------------------------------------------

class FakeImage:
    def __init__(self, ref, image_id):
        self.tags = [ref]
        self.id = image_id


class FakeContainer:
    def __init__(self, engine, name, image_ref, host_port, environment):
        self.engine = engine
        self.name = name
        self.image_ref = image_ref
        self.host_port = host_port
        self.status = "running"
        self.attrs = {
            "NetworkSettings": {
                "Ports": {
                    "8000/tcp": [{"HostIp": "0.0.0.0", "HostPort": str(host_port)}]
                }
            },
            "Config": {
                "Env": [f"{key}={value}" for key, value in (environment or {}).items()]
            },
        }

    @property
    def image(self):
        return FakeImage(self.image_ref, self.engine.images[self.image_ref])

    def reload(self):
        pass

    def start(self):
        self.engine.events.append(("start", self.name, self.image_ref))
        self.status = "running"

    def stop(self):
        self.engine.events.append(("stop", self.name, self.image_ref))
        self.status = "exited"

    def remove(self, force=False):
        self.engine.events.append(("remove", self.name, self.image_ref))
        if self.engine.containers.get(self.name) is self:
            del self.engine.containers[self.name]


class FakeContainers:
    def __init__(self, engine):
        self.engine = engine

    def get(self, name):
        try:
            return self.engine.containers[name]
        except KeyError:
            raise docker.errors.NotFound(f"No such container: {name}")

    def list(self):
        return [c for c in self.engine.containers.values() if c.status == "running"]

    def run(self, image, name, ports, environment=None, detach=True):
        if name in self.engine.containers:
            raise docker.errors.APIError(f"Conflict: name {name} in use")
        if image not in self.engine.images:
            raise docker.errors.ImageNotFound(f"No such image: {image}")
        host_port = ports["8000/tcp"]
        if host_port is None:
            self.engine.next_ephemeral += 1
            host_port = self.engine.next_ephemeral
        container = FakeContainer(self.engine, name, image, host_port, environment)
        self.engine.containers[name] = container
        self.engine.events.append(("run", name, image))
        return container


class FakeImages:
    def __init__(self, engine):
        self.engine = engine

    def get(self, ref):
        if ref not in self.engine.images:
            raise docker.errors.ImageNotFound(f"No such image: {ref}")
        return FakeImage(ref, self.engine.images[ref])

    def pull(self, ref):
        raise docker.errors.APIError("pull disabled in tests")


class FakeEngine:
    def __init__(self):
        self.images = {}
        self.containers = {}
        self.events = []
        self.next_ephemeral = 49000
        self.unhealthy_images = set()
        # Host ports used by processes other than containers.
        self.busy_host_ports = set()
        # Optional override: callable(container) -> bool
        self.health_policy = None
        self.containers_api = FakeContainers(self)
        self.images_api = FakeImages(self)

    # docker.DockerClient surface used by main.py
    @property
    def client(self):
        return mock.Mock(containers=self.containers_api, images=self.images_api)

    def add_image(self, ref):
        self.images[ref] = "sha256:" + hashlib.sha256(ref.encode()).hexdigest()

    def start_existing(self, name, image_ref, host_port, environment=None):
        if image_ref not in self.images:
            self.add_image(image_ref)
        container = FakeContainer(self, name, image_ref, host_port, environment)
        self.containers[name] = container
        return container

    def is_healthy(self, container):
        if self.health_policy is not None:
            return self.health_policy(container)
        return container.image_ref not in self.unhealthy_images

    def health_check(self, url, retries=10, delay=2):
        port = int(url.split("://", 1)[1].split("/", 1)[0].rsplit(":", 1)[1])
        for container in self.containers.values():
            if container.status == "running" and container.host_port == port:
                return self.is_healthy(container)
        return False


@pytest.fixture
def engine(monkeypatch, tmp_path):
    fake = FakeEngine()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(main, "docker_client", fake.client)
    monkeypatch.setattr(main, "health_check", fake.health_check)
    monkeypatch.setattr(
        main, "host_port_is_free", lambda port: port not in fake.busy_host_ports
    )
    main.DEPLOYMENT_PORTS.clear()
    return fake


@pytest.fixture
def fake_repo_commands(monkeypatch, engine):
    """Stub `git clone`, `git rev-parse` and `docker build` for repository deploys."""
    commit = "0123456789abcdef0123456789abcdef01234567"
    builds = []
    dockerfiles = []
    # Files the fake clone writes; tests may replace this mapping.
    repo_files = {"app.py": "print('app')\n", "requirements.txt": ""}

    def run(args, **kwargs):
        if args[:2] == ["git", "clone"]:
            work_dir = Path(args[-1])
            for name, content in repo_files.items():
                (work_dir / name).write_text(content)
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[:2] == ["git", "-C"] and "rev-parse" in args:
            return subprocess.CompletedProcess(args, 0, commit + "\n", "")
        if args[:2] == ["docker", "build"]:
            tag = args[args.index("-t") + 1]
            builds.append(tag)
            dockerfiles.append((Path(args[-1]) / "Dockerfile").read_text())
            engine.add_image(tag)
            return subprocess.CompletedProcess(args, 0, "built", "")
        raise AssertionError(f"unexpected subprocess call: {args}")

    monkeypatch.setattr(main.subprocess, "run", run)
    return {
        "commit": commit,
        "builds": builds,
        "dockerfiles": dockerfiles,
        "repo_files": repo_files,
    }
