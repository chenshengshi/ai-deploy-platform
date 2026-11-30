from app.project_data.data_exposures import _compose_service_for_data_type


def test_exposure_resolves_mysql_service_named_db():
    documents = [{
        "services": {
            "db": {"image": "mysql:8.4"},
            "backend": {"image": "example/backend"},
        },
    }]
    assert _compose_service_for_data_type(documents, "mysql") == "db"


def test_exposure_prefers_explicit_service_name():
    documents = [{
        "services": {
            "database": {"image": "mariadb:11"},
            "mysql": {"image": "mysql:8.4"},
        },
    }]
    assert _compose_service_for_data_type(documents, "mysql") == "mysql"


def test_exposure_rejects_ambiguous_data_services():
    documents = [{
        "services": {
            "primary-db": {"image": "mysql:8.4"},
            "reporting-db": {"image": "mysql:8.4"},
        },
    }]
    assert _compose_service_for_data_type(documents, "mysql") is None


def test_exposure_prefers_the_host_used_by_the_project():
    documents = [{
        "services": {
            "arm": {"build": {"context": "./database"}},
            "reporting-db": {"image": "mysql:8.4"},
        },
    }]
    assert _compose_service_for_data_type(documents, "mysql", "arm") == "arm"
