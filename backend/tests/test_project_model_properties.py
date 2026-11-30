import json

from app.models import Project


def test_project_analysis_and_integration_policy_are_independent():
    project = Project()
    project.integration_analysis_json = json.dumps({"status": "completed", "integration_bindings": {"mysql": {"host": "DB_HOST"}}})
    project.integration_policy_json = json.dumps({"mysql": "external"})

    assert project.source_analysis["status"] == "completed"
    assert project.source_analysis["integration_bindings"]["mysql"]["host"] == "DB_HOST"
    assert project.integration_policy == {"mysql": "external"}
