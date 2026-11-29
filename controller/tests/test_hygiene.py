"""Hygiene fixes: dependencies (H1), legacy desired state (C3),
Python/Node build files (R1)."""

import json
import re
from pathlib import Path

import pytest

import main

CONTROLLER_DIR = Path(main.__file__).resolve().parent
REPO = "https://github.com/example/shop.git"


def deploy(app="shop", user="alice", runtime="auto"):
    return main.deploy_repository_sync(
        {"repository": REPO, "application": app, "runtime": runtime}, user
    )


# ---------------------------------------------------------------------------
# H1: every third-party import is declared
# ---------------------------------------------------------------------------

def test_requirements_cover_controller_imports():
    declared = {
        re.split(r"[<>=!~\[ ]", line.strip())[0].lower()
        for line in (CONTROLLER_DIR / "requirements.txt").read_text().splitlines()
        if line.strip() and not line.startswith("#")
    }
    # import name -> distribution name
    needed = {"fastapi": "fastapi", "uvicorn": "uvicorn", "docker": "docker",
              "requests": "requests", "jwt": "pyjwt", "starlette": "fastapi"}
    source = (CONTROLLER_DIR / "main.py").read_text()
    imported = set(re.findall(r"^(?:from|import) (\w+)", source, re.M))
    for module, distribution in needed.items():
        if module in imported:
            assert distribution in declared, f"{distribution} missing for import {module}"


def test_dev_requirements_include_runtime_and_pytest():
    lines = (CONTROLLER_DIR / "requirements-dev.txt").read_text().split()
    assert "-r" in lines and "requirements.txt" in lines and "pytest" in lines


# ---------------------------------------------------------------------------
# C3: deploys keep everything already in desired_state.json
# ---------------------------------------------------------------------------

def test_deploy_keeps_legacy_applications(engine, fake_repo_commands):
    legacy = {"applications": {"old-app": {"version": "1", "image": "old:1"}}}
    Path("desired_state.json").write_text(json.dumps(legacy))

    assert deploy()["status"] == "success"

    state = json.loads(Path("desired_state.json").read_text())
    assert state["applications"] == legacy["applications"]
    assert "shop" in state["users"]["alice"]["applications"]


def test_deploy_keeps_other_users_and_unknown_keys(engine, fake_repo_commands):
    existing = {"users": {"bob": {"applications": {"blog": {"image": "blog:1", "port": 8100}},
                                  "note": "kept"}},
                "schema_version": 2}
    Path("desired_state.json").write_text(json.dumps(existing))

    assert deploy()["status"] == "success"

    state = json.loads(Path("desired_state.json").read_text())
    assert state["users"]["bob"] == existing["users"]["bob"]
    assert state["schema_version"] == 2


def test_deploy_into_user_without_applications_key(engine, fake_repo_commands):
    Path("desired_state.json").write_text(json.dumps({"users": {"alice": {}}}))
    assert deploy()["status"] == "success"
    state = json.loads(Path("desired_state.json").read_text())
    assert "shop" in state["users"]["alice"]["applications"]


def test_desired_state_write_leaves_no_temp_files(engine, fake_repo_commands):
    assert deploy()["status"] == "success"
    assert list(Path(".").glob("*.tmp")) == []


# ---------------------------------------------------------------------------
# R1: generated build files
# ---------------------------------------------------------------------------

def run_lines(dockerfile):
    return [line for line in dockerfile.splitlines() if line.startswith(("RUN", "CMD"))]


@pytest.mark.parametrize("files,expected_run", [
    ({"app.py", "requirements.txt", "pyproject.toml"}, "RUN pip install --no-cache-dir -r requirements.txt"),
    ({"app.py", "pyproject.toml"}, "RUN pip install --no-cache-dir ."),
    ({"app.py", "Pipfile"}, "RUN pip install --no-cache-dir pipenv && pipenv lock && pipenv install --system --deploy && pip uninstall -y pipenv"),
    ({"app.py", "Pipfile", "Pipfile.lock"}, "RUN pip install --no-cache-dir pipenv && pipenv install --system --deploy && pip uninstall -y pipenv"),
])
def test_python_dependency_install(files, expected_run):
    dockerfile, error = main.generate_dockerfile("python", files)
    assert error is None
    assert run_lines(dockerfile) == [expected_run, 'CMD ["python", "app.py"]']


def test_python_without_dependency_file_skips_install():
    dockerfile, error = main.generate_dockerfile("python", {"server.py"})
    assert error is None
    assert run_lines(dockerfile) == ['CMD ["python", "server.py"]']


def test_python_entry_file_order():
    dockerfile, _ = main.generate_dockerfile("python", {"main.py", "server.py", "app.py"})
    assert 'CMD ["python", "app.py"]' in dockerfile


def test_python_without_entry_file():
    dockerfile, error = main.generate_dockerfile("python", {"requirements.txt", "run.py"})
    assert dockerfile is None and "entry file not found" in error


@pytest.mark.parametrize("files,install", [
    ({"package.json", "package-lock.json"}, "RUN npm ci"),
    ({"package.json"}, "RUN npm install"),
])
def test_node_install(files, install):
    dockerfile, error = main.generate_dockerfile("node", files)
    assert error is None and install in dockerfile.splitlines()


def test_node_without_package_json():
    assert main.generate_dockerfile("node", {"server.js"})[1] == "package.json not found"


def test_unsupported_runtime():
    assert main.generate_dockerfile("ruby", {"app.rb"})[1] == "Unsupported runtime: ruby"


def test_pyproject_repository_deploys(engine, fake_repo_commands):
    fake_repo_commands["repo_files"].clear()
    fake_repo_commands["repo_files"].update({
        "app.py": "print('app')\n",
        "pyproject.toml": "[project]\nname = 'shop'\nversion = '1.0'\n",
    })

    result = deploy()

    assert result["status"] == "success", result
    assert result["runtime"] == "python"
    assert "RUN pip install --no-cache-dir ." in fake_repo_commands["dockerfiles"][0]


def test_explicit_python_runtime_without_dependency_file_deploys(engine, fake_repo_commands):
    fake_repo_commands["repo_files"].clear()
    fake_repo_commands["repo_files"]["app.py"] = "print('app')\n"

    result = deploy(runtime="python")

    assert result["status"] == "success", result
    assert "pip install" not in fake_repo_commands["dockerfiles"][0]


def test_auto_runtime_without_markers_is_rejected(engine, fake_repo_commands):
    fake_repo_commands["repo_files"].clear()
    fake_repo_commands["repo_files"]["app.py"] = "print('app')\n"

    result = deploy()

    assert result["status"] == "error"
    assert "detect" in result["message"]
    assert fake_repo_commands["builds"] == []
