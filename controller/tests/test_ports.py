"""Host port selection tests (audit issue D2).

Before the fix, a redeploy skipped the port its own container was using
and moved the app to the next port (observed live: 8000 -> 8001), and
stopped apps' ports were treated as free, so two apps in desired state
could both claim 8000.
"""

import json

import main

REPO = "https://github.com/example/app.git"


def write_state(apps):
    """apps: {(user, app): port}"""
    users = {}
    for (user, app), port in apps.items():
        users.setdefault(user, {"applications": {}})["applications"][app] = {
            "version": "1", "image": f"{app}:1", "port": port,
        }
    with open("desired_state.json", "w") as file:
        json.dump({"users": users}, file)


def desired_port(user, app):
    with open("desired_state.json") as file:
        return json.load(file)["users"][user]["applications"][app]["port"]


def deploy(user, app):
    return main.deploy_repository_sync(
        {"repository": REPO, "branch": "main", "application": app}, user
    )


def test_redeploy_keeps_port_of_running_app(engine, fake_repo_commands):
    write_state({("alice", "shop"): 8000})
    engine.start_existing("shop", "shop:1", 8000)

    result = deploy("alice", "shop")

    assert result["status"] == "success", result
    assert result["port"] == 8000
    assert engine.containers["shop"].host_port == 8000
    assert desired_port("alice", "shop") == 8000


def test_redeploy_keeps_port_of_stopped_app(engine, fake_repo_commands):
    write_state({("alice", "shop"): 8005})
    engine.start_existing("shop", "shop:1", 8005).status = "exited"

    result = deploy("alice", "shop")

    assert result["port"] == 8005


def test_repeated_redeploys_never_drift(engine, fake_repo_commands):
    write_state({("alice", "shop"): 8000})
    engine.start_existing("shop", "shop:1", 8000)

    ports = [deploy("alice", "shop")["port"] for _ in range(3)]

    assert ports == [8000, 8000, 8000]


def test_new_app_skips_ports_of_stopped_apps_in_desired_state(engine, fake_repo_commands):
    # bob's app is stopped (no container), but its port stays reserved.
    write_state({("bob", "api"): 8000, ("bob", "web"): 8001})

    result = deploy("alice", "shop")

    assert result["port"] == 8002


def test_new_app_skips_ports_of_unrelated_containers(engine, fake_repo_commands):
    write_state({})
    engine.start_existing("demoapp", "demo:1", 8000)

    assert deploy("alice", "shop")["port"] == 8001


def test_new_app_skips_ports_used_by_other_processes(engine, fake_repo_commands):
    write_state({})
    engine.busy_host_ports.update({8000, 8001})

    assert deploy("alice", "shop")["port"] == 8002


def test_app_sharing_a_port_with_another_app_moves(engine, fake_repo_commands):
    # Existing data on this machine had two apps both desired on 8000.
    write_state({("alice", "old"): 8000, ("alice", "shop"): 8000})

    result = deploy("alice", "shop")

    assert result["port"] == 8001
    assert desired_port("alice", "old") == 8000


def test_port_held_by_in_flight_deployment_is_skipped(engine, fake_repo_commands):
    write_state({})
    main.DEPLOYMENT_PORTS["other"] = 8000

    assert deploy("alice", "shop")["port"] == 8001
    # The finished deployment released its own reservation.
    assert "shop" not in main.DEPLOYMENT_PORTS
    assert main.DEPLOYMENT_PORTS == {"other": 8000}


def test_no_free_port_is_reported(engine, fake_repo_commands):
    write_state({})
    engine.busy_host_ports.update(main.APPLICATION_PORTS)

    result = deploy("alice", "shop")

    assert result["status"] == "error"
    assert "No free host port" in result["message"]
    assert "shop" not in engine.containers


def test_host_port_is_free_detects_listener():
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("0.0.0.0", 0))
        listener.listen()
        port = listener.getsockname()[1]
        assert main.host_port_is_free(port) is False
