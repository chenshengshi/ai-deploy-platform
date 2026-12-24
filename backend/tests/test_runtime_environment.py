from types import SimpleNamespace

from app.config import encrypt
from app.deployment.integration_environment import compose_runtime_env, effective_project_environment, environment_values
from app.deployment.runtime_environment import application_environment


def test_user_environment_is_injected_into_application_service():
    values = {"ADMIN_OPEN": "1", "ALLOW_PLAIN_HTTP": "1"}
    result = application_environment(
        values, service_name="portal", service={"build": "."}, routed_services={"portal"},
    )
    assert result == values


def test_compose_uses_platform_allocated_port_despite_placeholder():
    text = compose_runtime_env({
        "YUNZHOU_HOST_PORT": "由平台分配的宿主机端口",
        "COMPOSE_PROJECT_NAME": "incorrect-project",
        "APP_SETTING": "preserved",
    }, "project-release", 10017)
    assert text.count("YUNZHOU_HOST_PORT=") == 1
    assert environment_values(text) == {
        "YUNZHOU_HOST_PORT": "10017",
        "COMPOSE_PROJECT_NAME": "project-release",
        "APP_SETTING": "preserved",
    }


def test_user_environment_is_not_leaked_to_dependency_service():
    result = application_environment(
        {"APP_SECRET": "secret"}, service_name="mysql", service={"image": "mysql:8.4"}, routed_services={"web"},
    )
    assert result == {}


def test_external_source_database_values_override_stale_managed_aliases():
    project = SimpleNamespace(
        integration_policy={"mysql": "external"},
        env_text_encrypted=encrypt(
            "MYSQL_HOST=192.168.4.16\nMYSQL_PORT=60306\nMYSQL_DATABASE=wms\n"
            "MYSQL_USERNAME=root\nMYSQL_PASSWORD=current-password\n"
        ),
        managed_env_text=(
            "YUNZHOU_MYSQL_HOST=old-host\nYUNZHOU_MYSQL_PORT=3306\n"
            "YUNZHOU_MYSQL_DATABASE=old-db\nYUNZHOU_MYSQL_USERNAME=old-user\n"
            "YUNZHOU_MYSQL_PASSWORD=stale-password\n"
        ),
    )

    values = environment_values(effective_project_environment(project))

    assert values["YUNZHOU_MYSQL_HOST"] == "192.168.4.16"
    assert values["YUNZHOU_MYSQL_PORT"] == "60306"
    assert values["YUNZHOU_MYSQL_DATABASE"] == "wms"
    assert values["YUNZHOU_MYSQL_USERNAME"] == "root"
    assert values["YUNZHOU_MYSQL_PASSWORD"] == "current-password"
    # The platform keeps this selection as policy; it is not application
    # configuration and must not be written into the release .env file.
    assert "YUNZHOU_MYSQL_MODE" not in values
