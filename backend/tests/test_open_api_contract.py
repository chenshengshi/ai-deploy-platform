import unittest
import asyncio
import io
import json
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import HTTPException
from starlette.datastructures import UploadFile
from starlette.requests import Request

from app.main import app
from app.models import DeploymentSettings, Node, OpenApiToken, Project
from app.open_api.auth import require_open_api_token, token_digest
from app.open_api.deployment_service import project_slug
from app.node_defaults import default_deployment_node
from app.open_api.image_source import validate_image_reference
from app.open_api import deployment_routes


class FakeSession:
    def __init__(self, item=None):
        self.item = item
        self.committed = False

    def scalar(self, *_args, **_kwargs):
        return self.item

    def commit(self):
        self.committed = True


class OpenApiContractTests(unittest.TestCase):
    def test_routes_are_exposed_from_the_dedicated_open_api_module(self):
        routes = {(route.path, method) for route in app.routes for method in (getattr(route, "methods", None) or set())}
        self.assertIn(("/api/open/v1/deployments", "POST"), routes)
        self.assertIn(("/api/open/v1/image-deployments", "POST"), routes)
        self.assertIn(("/api/open/v1/image-archives", "POST"), routes)
        self.assertIn(("/api/open/v1/deployments/{task_id}", "GET"), routes)
        self.assertIn(("/api/open/v1/projects/{external_project_id}", "GET"), routes)
        self.assertIn(("/api/open/v1/projects/{external_project_id}", "DELETE"), routes)
        self.assertIn(("/api/nodes/{item_id}/delete-preview", "GET"), routes)

    def test_external_identity_becomes_a_stable_safe_slug(self):
        self.assertEqual(project_slug("数灵应用工坊 / 我的应用"), project_slug("数灵应用工坊 / 我的应用"))
        self.assertRegex(project_slug("数灵应用工坊 / 我的应用"), r"^studio-[a-f0-9]{16}$")

    def test_open_api_rejects_a_project_name_owned_by_another_project(self):
        class Session:
            def scalar(self, *_args, **_kwargs):
                return "other-project-id"

        with self.assertRaises(HTTPException) as raised:
            deployment_routes._ensure_project_name_available(Session(), " 已有项目 ")
        self.assertEqual(raised.exception.status_code, 409)
        self.assertEqual(raised.exception.detail, "项目名称已存在，请使用其他项目名称")

    def test_open_api_keeps_the_existing_name_when_there_is_no_other_owner(self):
        class Session:
            def scalar(self, *_args, **_kwargs):
                return None

        self.assertEqual(
            deployment_routes._ensure_project_name_available(Session(), " 当前项目 ", "current-project-id"),
            "当前项目",
        )

    def test_open_api_default_node_uses_the_shared_selector(self):
        configured = Node(id="node-default", name="默认", host="10.0.0.1", enabled=True)

        class Session:
            def get(self, model, item_id):
                if model is DeploymentSettings and item_id == "default":
                    return DeploymentSettings(id="default", default_node_id="node-default")
                if model is Node and item_id == "node-default":
                    return configured
                return None

            def scalar(self, *_args, **_kwargs):
                raise AssertionError("已配置默认服务器时不应回退到其他服务器")

        self.assertIs(default_deployment_node(Session()), configured)

    def test_external_project_link_is_deleted_with_its_project(self):
        relation = Project.open_api_link.property
        self.assertIn("delete-orphan", relation.cascade)
        self.assertTrue(relation.passive_deletes)

    def test_valid_bearer_token_updates_last_used_timestamp(self):
        raw = "yzp_unit_test"
        item = OpenApiToken(token_hash=token_digest(raw), token_prefix="yzp_unit_test", name="测试", active=True)
        db = FakeSession(item)
        request = Request({"type": "http", "method": "GET", "path": "/", "headers": [(b"authorization", f"Bearer {raw}".encode())]})
        self.assertIs(require_open_api_token(request, db), item)
        self.assertTrue(db.committed)
        self.assertIsNotNone(item.last_used_at)

    def test_expired_token_is_rejected(self):
        raw = "yzp_expired_test"
        item = OpenApiToken(
            token_hash=token_digest(raw), token_prefix="yzp_expired", name="过期测试",
            active=True, expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        )
        request = Request({"type": "http", "method": "GET", "path": "/", "headers": [(b"authorization", f"Bearer {raw}".encode())]})
        with self.assertRaises(HTTPException) as raised:
            require_open_api_token(request, FakeSession(item))
        self.assertEqual(raised.exception.status_code, 401)

    def test_image_reference_rejects_path_traversal_and_keeps_registry_paths(self):
        self.assertEqual(validate_image_reference("registry.example:5000/apps/web:20261201"), "registry.example:5000/apps/web:20261201")
        with self.assertRaises(HTTPException):
            validate_image_reference("registry.example/apps/../web:latest")

    def test_image_archive_accepts_docker_save_manifest_and_recovers_the_tag(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive_path = root / "image.tar"
            payload = json.dumps([{"Config": "config.json", "RepoTags": ["yunzhou.hub:5000/yunzhou/crm-api:202611301405"], "Layers": []}]).encode()
            with tarfile.open(archive_path, "w") as bundle:
                item = tarfile.TarInfo("manifest.json")
                item.size = len(payload)
                bundle.addfile(item, io.BytesIO(payload))
            previous = deployment_routes.settings.platform_data_root
            deployment_routes.settings.platform_data_root = str(root / "platform")
            try:
                upload = UploadFile(filename="crm-api.tar", file=io.BytesIO(archive_path.read_bytes()))
                saved, image = asyncio.run(deployment_routes._save_image_archive("project-1", upload))
            finally:
                deployment_routes.settings.platform_data_root = previous
            self.assertTrue(Path(saved).is_file())
            self.assertEqual(image, "yunzhou.hub:5000/yunzhou/crm-api:202611301405")


if __name__ == "__main__":
    unittest.main()
