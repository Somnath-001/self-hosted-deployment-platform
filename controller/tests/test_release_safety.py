"""Release-safety tests: candidate gate, rollback, immutable tags, restart.

Covers audit issues D1 (repository deploys could not roll back because
every build overwrote `:latest` and no previous image was passed) and
D3 (Restart removed the healthy container before validating the image).
"""

import json

import main

APP = "shop"
OWNER = "alice"
REPO = "https://github.com/example/shop.git"


def write_desired_state(image, port=8000):
    state = {
        "users": {
            OWNER: {
                "applications": {
                    APP: {
                        "version": image.split(":")[-1],
                        "image": image,
                        "port": port,
                        "environment": {"APP_NAME": APP},
                    }
                }
            }
        }
    }
    with open("desired_state.json", "w") as file:
        json.dump(state, file)
    return state


def read_desired_state():
    with open("desired_state.json") as file:
        return json.load(file)


def deploy_from_repo():
    return main.deploy_repository_sync(
        {"repository": REPO, "branch": "main", "application": APP},
        OWNER,
    )


# ---------------------------------------------------------------------------
# deploy_container: candidate gate and rollback
# ---------------------------------------------------------------------------

def test_unhealthy_candidate_never_replaces_running_release(engine):
    old = engine.start_existing(APP, "shop:v1", 8000)
    engine.add_image("shop:v2")
    engine.unhealthy_images.add("shop:v2")

    result = main.deploy_container(
        APP, "shop:v2", previous_image="shop:v1", config={"port": 8000}
    )

    assert result["status"] == "failed"
    assert "previous release preserved" in result["reason"]
    assert engine.containers[APP] is old
    assert old.status == "running"
    assert ("stop", APP, "shop:v1") not in engine.events


def test_production_health_failure_rolls_back_to_previous_image(engine):
    engine.start_existing(APP, "shop:v1", 8000, {"APP_NAME": APP})
    engine.add_image("shop:v2")
    # v2 passes as a candidate but fails once promoted.
    engine.health_policy = lambda c: c.image_ref == "shop:v1" or c.name.endswith("-candidate")

    result = main.deploy_container(
        APP,
        "shop:v2",
        previous_image="shop:v1",
        config={"port": 8000},
        previous_config={"port": 8000, "environment": {"APP_NAME": APP}},
    )

    assert result["status"] == "rolled_back"
    assert "rolled back to shop:v1" in result["reason"]
    running = engine.containers[APP]
    assert running.image_ref == "shop:v1"
    assert running.status == "running"
    assert running.host_port == 8000


def test_failed_rollback_is_reported(engine):
    engine.start_existing(APP, "shop:v1", 8000)
    engine.add_image("shop:v2")
    engine.health_policy = lambda c: c.name.endswith("-candidate")

    result = main.deploy_container(
        APP, "shop:v2", previous_image="shop:v1", config={"port": 8000}
    )

    assert result["status"] == "failed"
    assert "rollback to shop:v1 also failed" in result["reason"]
    with open("deployment_logs.json") as file:
        events = [log["event"] for log in json.load(file)["logs"]]
    assert "rollback_failed" in events


def test_production_failure_without_previous_release_says_so(engine):
    engine.add_image("shop:v1")
    engine.health_policy = lambda c: c.name.endswith("-candidate")

    result = main.deploy_container(APP, "shop:v1", config={"port": 8000})

    assert result["status"] == "failed"
    assert "no previous release to restore" in result["reason"]


def test_image_ref_falls_back_to_id_when_tag_is_gone(engine):
    container = engine.start_existing(APP, "shop:v1", 8000)
    image_id = engine.images["shop:v1"]
    container.__class__ = type(
        "UntaggedContainer",
        (container.__class__,),
        {"image": property(lambda self: type("I", (), {"tags": [], "id": image_id})())},
    )

    assert main.get_container_image_ref(container) == image_id


# ---------------------------------------------------------------------------
# deploy_repository_sync: immutable tags + previous image (D1)
# ---------------------------------------------------------------------------

def test_repository_deploy_uses_unique_tag_and_keeps_old_image(engine, fake_repo_commands):
    write_desired_state("deployhub/shop:latest", port=8000)
    engine.start_existing(APP, "deployhub/shop:latest", 8000)
    old_image_id = engine.images["deployhub/shop:latest"]

    result = deploy_from_repo()

    assert result["status"] == "success", result
    tag = fake_repo_commands["builds"][0]
    assert not tag.endswith(":latest")
    assert tag.startswith("deployhub/shop:" + fake_repo_commands["commit"][:12] + "-")
    # The previous release's image was not overwritten by the build.
    assert engine.images["deployhub/shop:latest"] == old_image_id

    app_state = read_desired_state()["users"][OWNER]["applications"][APP]
    assert app_state["image"] == tag
    assert app_state["commit"] == fake_repo_commands["commit"]
    assert app_state["version"] == tag.split(":")[-1]


def test_repository_deploy_rolls_back_when_new_release_fails(engine, fake_repo_commands):
    write_desired_state("shop:v1", port=8000)
    engine.start_existing(APP, "shop:v1", 8000, {"APP_NAME": APP})

    # Any freshly built image passes as candidate but fails in production.
    engine.health_policy = lambda c: c.image_ref == "shop:v1" or c.name.endswith("-candidate")

    result = deploy_from_repo()

    assert result["status"] == "failed"
    assert result["deployment"]["status"] == "rolled_back"
    assert "rolled back to shop:v1" in result["message"]

    running = engine.containers[APP]
    assert running.image_ref == "shop:v1"
    assert running.status == "running"
    assert running.host_port == 8000

    # Desired state still points at the release that is actually running.
    assert read_desired_state()["users"][OWNER]["applications"][APP]["image"] == "shop:v1"


def test_repository_deploy_unhealthy_candidate_leaves_desired_state(engine, fake_repo_commands):
    write_desired_state("shop:v1", port=8000)
    old = engine.start_existing(APP, "shop:v1", 8000)
    engine.health_policy = lambda c: c.image_ref == "shop:v1"

    result = deploy_from_repo()

    assert result["status"] == "failed"
    assert engine.containers[APP] is old and old.status == "running"
    assert read_desired_state()["users"][OWNER]["applications"][APP]["image"] == "shop:v1"


# ---------------------------------------------------------------------------
# restart_application (D3)
# ---------------------------------------------------------------------------

def test_restart_with_bad_desired_image_keeps_running_container(engine):
    write_desired_state("shop:bad")
    old = engine.start_existing(APP, "shop:good", 8000)
    engine.add_image("shop:bad")
    engine.unhealthy_images.add("shop:bad")

    result = main.restart_application(APP, current_user=OWNER)

    assert result["status"] == "error"
    assert result["message"]
    assert engine.containers[APP] is old
    assert old.status == "running"
    assert ("stop", APP, "shop:good") not in engine.events
    assert ("remove", APP, "shop:good") not in engine.events


def test_restart_healthy_replaces_container_on_same_port(engine):
    write_desired_state("shop:v1", port=8000)
    old = engine.start_existing(APP, "shop:v1", 8000)

    result = main.restart_application(APP, current_user=OWNER)

    assert result["status"] == "restarted"
    assert result["deployment"]["status"] == "healthy"
    new = engine.containers[APP]
    assert new is not old
    assert new.host_port == 8000 and new.status == "running"


def test_restart_recreates_missing_container(engine):
    write_desired_state("shop:v1", port=8000)
    engine.add_image("shop:v1")

    result = main.restart_application(APP, current_user=OWNER)

    assert result["status"] == "restarted"
    assert engine.containers[APP].image_ref == "shop:v1"


def test_restart_rejects_other_users_application(engine):
    write_desired_state("shop:v1")
    old = engine.start_existing(APP, "shop:v1", 8000)

    result = main.restart_application(APP, current_user="mallory")

    assert result["status"] == "error"
    assert engine.containers[APP] is old


def test_builds_in_the_same_second_get_distinct_tags(engine, fake_repo_commands):
    write_desired_state("shop:v1", port=8000)
    engine.start_existing(APP, "shop:v1", 8000)

    first = deploy_from_repo()
    second = deploy_from_repo()

    assert first["image"] != second["image"]
    # The first build's image still exists for rollback.
    assert first["image"] in engine.images
