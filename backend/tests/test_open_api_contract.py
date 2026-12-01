import unittest
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from starlette.requests import Request

from app.main import app
from app.models import OpenApiToken
from app.open_api.auth import require_open_api_token, token_digest
from app.open_api.deployment_service import project_slug
from app.open_api.image_source import validate_image_reference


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
        self.assertIn(("/api/open/v1/deployments/{task_id}", "GET"), routes)
        self.assertIn(("/api/open/v1/projects/{external_project_id}", "GET"), routes)

    def test_external_identity_becomes_a_stable_safe_slug(self):
        self.assertEqual(project_slug("数灵应用工坊 / 我的应用"), project_slug("数灵应用工坊 / 我的应用"))
        self.assertRegex(project_slug("数灵应用工坊 / 我的应用"), r"^studio-[a-f0-9]{16}$")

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


if __name__ == "__main__":
    unittest.main()
