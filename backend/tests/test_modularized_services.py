import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

import yaml

from app.backup import load_backup_config, save_backup_config
from app.build_planning import (
    normalize_inline_dockerfile,
    strip_generated_code_fence,
    valid_generated_dockerfile,
)
from app.config import encrypt, settings
from app.deployer import (
    _compose_service_container_port,
    _compose_service_mapping,
    _dockerfile_exposed_port,
    _public_path_from_value as deployer_public_path_from_value,
    analyze_repository_topology,
    reconcile_managed_integrations,
    delete_deployment_resources,
    restore_release_images,
    start_deployment,
    stop_deployment,
    prepare_build,
    prepare_compose_image_override,
    split_compose_runtime,
)
from app.deployment.build_preparation import prepare_build as modular_prepare_build
from app.deployment.compose_plan import prepare_compose_image_override as modular_prepare_compose_image_override
from app.deployment.compose_split import split_compose_runtime as modular_split_compose_runtime
from app.deployment.image_restore import restore_release_images as modular_restore_release_images
from app.deployment.release_cleanup import delete_deployment_resources as modular_delete_deployment_resources
from app.deployment.release_runtime import (
    start_deployment as modular_start_deployment,
    stop_deployment as modular_stop_deployment,
)
from app.deployment.source_optimization import optimize_staged_sources
from app.deployment import orchestrator
from app.deployment.integration_reconcile import reconcile_managed_integrations as modular_reconcile_managed_integrations
from app.deployment.data_services import _data_aliases
from app.deployment.launch_config import _redact
from app.deployment.architecture import (
    analyze_repository_topology as architecture_analyze_repository_topology,
    analyze_runtime_dependencies,
    find_compose,
)
from app.main import app
from app.source_inspection import (
    _FRONTEND_API_ENV_KEYS,
    _executable_jar_score,
    detect_frontend_api_routes,
    detect_frontend_public_base,
    detect_java_version,
    enforce_nginx_pid_compatibility,
)


class DeploymentSourceContractTests(unittest.TestCase):
    def test_user_nginx_dockerfile_gets_writable_pid_path(self):
        dockerfile = "FROM nginx:alpine\nCOPY dist/ /usr/share/nginx/html/\nCMD [\"nginx\", \"-g\", \"daemon off;\"]\n"
        repaired = enforce_nginx_pid_compatibility(dockerfile)
        self.assertIn("pid /tmp/nginx.pid;", repaired)
        self.assertIn("/etc/nginx/nginx.conf", repaired)
        self.assertEqual(repaired.count("yunzhou: nginx pid compatibility"), 1)

    def test_nginx_pid_compatibility_is_idempotent(self):
        dockerfile = "FROM nginx:alpine\nCMD [\"nginx\"]\n"
        repaired = enforce_nginx_pid_compatibility(dockerfile)
        self.assertEqual(enforce_nginx_pid_compatibility(repaired), repaired)

    def test_non_nginx_dockerfile_is_unchanged(self):
        dockerfile = "FROM node:22\nCMD [\"node\", \"server.mjs\"]\n"
        self.assertEqual(enforce_nginx_pid_compatibility(dockerfile), dockerfile)

    def test_reused_data_stack_keeps_new_source_service_aliases(self):
        aliases = _data_aliases({
            "db": {"image": "mysql:8.4", "networks": {"data": {"aliases": ["mysql"]}}},
            "cache": {"image": "redis:7.4", "networks": {"data": {"aliases": ["redis"]}}},
        })
        self.assertEqual(aliases["mysql"], {"db", "mysql"})
        self.assertEqual(aliases["redis"], {"cache", "redis"})
    def test_orchestrator_has_its_staged_source_optimizer(self):
        """The release pipeline must import every function it invokes."""
        self.assertIs(orchestrator.optimize_staged_sources, optimize_staged_sources)

    def test_main_only_owns_chat_and_health_endpoints(self):
        """Feature endpoints belong to their modules, not the application bootstrap."""
        main_routes = {
            (route.path, method)
            for route in app.routes
            for method in (getattr(route, "methods", None) or set())
            if getattr(getattr(route, "endpoint", None), "__module__", "") == "app.main"
        }
        self.assertEqual(main_routes, {("/api/chat", "POST"), ("/api/health", "GET")})

    def test_launch_config_route_is_registered_once(self):
        routes = [
            (route.path, method)
            for route in app.routes
            for method in (getattr(route, "methods", None) or set())
        ]
        self.assertEqual(routes.count(("/api/deployments/{item_id}/launch-config", "GET")), 1)

    def test_release_creation_and_history_routes_are_modularized_once(self):
        from app.deployment.release_routes import deploy, list_deployments, plan_log
        from app import main

        self.assertIs(main.plan_log, plan_log)
        self.assertEqual(plan_log({
            "port_mode": "自动分配", "host_port": None, "container_port": None,
            "node": "测试节点", "node_address": "127.0.0.1", "build_mode": "Dockerfile", "steps": [],
        }).splitlines()[0], "[计划] 发布前分析完成")
        routes = [
            (route.path, method)
            for route in app.routes
            for method in (getattr(route, "methods", None) or set())
        ]
        for route in (
            ("/api/projects/{item_id}/deploy", "POST"),
            ("/api/deployments", "GET"),
        ):
            self.assertEqual(routes.count(route), 1, route)
        self.assertEqual(deploy.__module__, "app.deployment.release_routes")
        self.assertEqual(list_deployments.__module__, "app.deployment.release_routes")

    def test_quick_release_route_is_owned_by_project_data_module(self):
        from app.project_data.quick_release import queue_project_quick_release

        routes = [
            (route.path, method)
            for route in app.routes
            for method in (getattr(route, "methods", None) or set())
        ]
        self.assertEqual(routes.count(("/api/projects/{item_id}/quick-release", "POST")), 1)
        self.assertEqual(queue_project_quick_release.__module__, "app.project_data.quick_release")

    def test_release_inspection_routes_are_modularized_once(self):
        from app.deployment.inspection_routes import restart_deployment_runtime_action
        from app import main

        self.assertIs(main._restart_deployment_runtime, restart_deployment_runtime_action)
        routes = [
            (route.path, method)
            for route in app.routes
            for method in (getattr(route, "methods", None) or set())
        ]
        for route in (
            ("/api/deployments/{item_id}", "GET"),
            ("/api/deployments/{item_id}/logs/download", "GET"),
            ("/api/deployments/{item_id}/gateway-config", "GET"),
            ("/api/deployments/{item_id}/runtime", "GET"),
            ("/api/deployments/{item_id}/restart", "POST"),
        ):
            self.assertEqual(routes.count(route), 1, route)

    def test_node_management_routes_are_registered_once(self):
        routes = [
            (route.path, method)
            for route in app.routes
            for method in (getattr(route, "methods", None) or set())
        ]
        for route in (
            ("/api/nodes", "GET"),
            ("/api/nodes", "POST"),
            ("/api/nodes/resources", "GET"),
            ("/api/nodes/{item_id}/docker-proxy-status", "GET"),
            ("/api/nodes/{item_id}/docker-proxy-config", "PUT"),
        ):
            self.assertEqual(routes.count(route), 1, route)

    def test_git_credential_routes_are_registered_once(self):
        routes = [
            (route.path, method)
            for route in app.routes
            for method in (getattr(route, "methods", None) or set())
        ]
        for route in (
            ("/api/credentials", "GET"),
            ("/api/credentials", "POST"),
            ("/api/credentials/{item_id}", "DELETE"),
            ("/api/credentials/test-git", "POST"),
        ):
            self.assertEqual(routes.count(route), 1, route)

    def test_project_setup_routes_are_registered_once(self):
        routes = [
            (route.path, method)
            for route in app.routes
            for method in (getattr(route, "methods", None) or set())
        ]
        for route in (
            ("/api/projects", "GET"),
            ("/api/projects", "POST"),
            ("/api/projects/{item_id}", "GET"),
            ("/api/projects/{item_id}/upload", "POST"),
            ("/api/projects/{item_id}/environment", "GET"),
        ):
            self.assertEqual(routes.count(route), 1, route)

    def test_network_proxy_routes_are_registered_once(self):
        routes = [
            (route.path, method)
            for route in app.routes
            for method in (getattr(route, "methods", None) or set())
        ]
        for route in (
            ("/api/settings/proxy", "GET"),
            ("/api/settings/proxy", "PUT"),
            ("/api/settings/proxy/test", "POST"),
        ):
            self.assertEqual(routes.count(route), 1, route)

    def test_api_method_and_path_pairs_are_unique(self):
        routes = [
            (route.path, method)
            for route in app.routes
            for method in (getattr(route, "methods", None) or set())
            if route.path.startswith("/api/")
        ]
        duplicates = sorted(route for route in set(routes) if routes.count(route) > 1)
        self.assertEqual(duplicates, [])

    def test_launch_config_preserves_exact_read_only_values(self):
        self.assertEqual(
            _redact(".env.runtime", "VISIBLE=1\nDB_PASSWORD=unsafe\nIP_HASH_SALT=unsafe"),
            "VISIBLE=1\nDB_PASSWORD=unsafe\nIP_HASH_SALT=unsafe",
        )
        rendered = _redact(
            "compose.yml",
            "environment:\n  SESSION_SECRET: unsafe\n  PUBLIC_VALUE: visible",
        )
        self.assertIn("SESSION_SECRET: unsafe", rendered)
        self.assertIn("PUBLIC_VALUE: visible", rendered)
        self.assertEqual(_redact("Dockerfile", "ARG API_TOKEN=unsafe"), "ARG API_TOKEN=unsafe")

    def test_release_lifecycle_uses_modular_implementations(self):
        self.assertIs(start_deployment, modular_start_deployment)
        self.assertIs(stop_deployment, modular_stop_deployment)
        self.assertIs(delete_deployment_resources, modular_delete_deployment_resources)
        self.assertIs(restore_release_images, modular_restore_release_images)
        self.assertIs(prepare_build, modular_prepare_build)
        self.assertIs(prepare_compose_image_override, modular_prepare_compose_image_override)
        self.assertIs(split_compose_runtime, modular_split_compose_runtime)
        self.assertIs(reconcile_managed_integrations, modular_reconcile_managed_integrations)

    def test_auto_build_uses_valid_repository_dockerfile_without_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Dockerfile").write_text(
                "FROM nginx:alpine\nCOPY public /usr/share/nginx/html\nEXPOSE 8080\n",
                encoding="utf-8",
            )
            (root / "public").mkdir()
            build_type, build_file, port = modular_prepare_build(directory, "auto")
            self.assertEqual((build_type, build_file, port), ("dockerfile", "Dockerfile", 8080))

    def test_auto_build_reports_invalid_repository_dockerfile_clearly(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "Dockerfile").write_text("COPY . /app\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "缺少 FROM"):
                modular_prepare_build(directory, "auto")

    def test_compose_port_uses_requested_multistage_target(self):
        dockerfile = (
            "FROM node:22 AS backend-runtime\nEXPOSE 8080\n"
            "FROM nginx:alpine AS frontend-runtime\nEXPOSE 80\n"
        )
        self.assertEqual(_dockerfile_exposed_port(dockerfile, "backend-runtime"), 8080)
        self.assertEqual(_dockerfile_exposed_port(dockerfile, "frontend-runtime"), 80)

    def test_compose_port_reads_final_runtime_build_definition(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".yunzhou.backend.runtime.Dockerfile").write_text(
                "FROM eclipse-temurin:17-jre\nEXPOSE 8080\n",
                encoding="utf-8",
            )
            service = {
                "build": {
                    "context": ".",
                    "dockerfile": ".yunzhou.backend.runtime.Dockerfile",
                }
            }
            self.assertEqual(_compose_service_container_port(root, service), 8080)

    def test_frontend_api_environment_keys_remain_available_to_deployer(self):
        from app import deployer

        self.assertEqual(deployer._FRONTEND_API_ENV_KEYS, _FRONTEND_API_ENV_KEYS)
        self.assertIs(deployer._executable_jar_score, _executable_jar_score)

    def test_external_database_is_injected_when_backend_has_no_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pom.xml").write_text("<project/>", encoding="utf-8")
            compose = root / ".yunzhou.compose.yml"
            compose.write_text(
                "services:\n  backend:\n    image: app:latest\n  frontend:\n    image: nginx:alpine\n",
                encoding="utf-8",
            )
            project = SimpleNamespace(
                env_text_encrypted=encrypt(
                    "YUNZHOU_MYSQL_MODE=external\n"
                    "YUNZHOU_MYSQL_HOST=db.internal\n"
                    "YUNZHOU_MYSQL_PORT=3306\n"
                    "YUNZHOU_MYSQL_DATABASE=app\n"
                    "YUNZHOU_MYSQL_USERNAME=user\n"
                    "YUNZHOU_MYSQL_PASSWORD=secret\n"
                ),
                source_analysis={"summary": "Java Spring Boot application requires Redis"},
                managed_env_text="",
                id="project-id",
                slug="project",
            )

            reconcile_managed_integrations(project, directory, compose.name)

            rendered = yaml.safe_load(compose.read_text(encoding="utf-8"))
            backend_env = rendered["services"]["backend"]["environment"]
            self.assertEqual(backend_env["DB_HOST"], "${YUNZHOU_MYSQL_HOST}")
            self.assertEqual(
                backend_env["SPRING_DATASOURCE_DRUID_MASTER_URL"],
                "jdbc:mysql://${YUNZHOU_MYSQL_HOST}:${YUNZHOU_MYSQL_PORT}/${YUNZHOU_MYSQL_DATABASE}",
            )
            self.assertEqual(backend_env["SPRING_REDIS_HOST"], "${YUNZHOU_REDIS_HOST}")
            self.assertIn("redis", rendered["services"])
            self.assertNotIn("environment", rendered["services"]["frontend"])


class BackupModuleTests(unittest.TestCase):
    def test_backup_routes_are_registered_once(self):
        routes = [
            (route.path, method)
            for route in app.routes
            for method in (getattr(route, "methods", None) or set())
        ]
        for route in (
            ("/api/settings/backups", "GET"),
            ("/api/settings/backups", "POST"),
            ("/api/settings/backups/schedule", "PUT"),
            ("/api/settings/backups/{name}/download", "GET"),
            ("/api/settings/backups/{name}", "DELETE"),
        ):
            self.assertEqual(routes.count(route), 1, route)

    def test_backup_config_round_trip_keeps_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "backup_root", directory):
                self.assertEqual(load_backup_config()["time"], "02:00")
                save_backup_config({"enabled": True, "time": "03:15", "retention": 7})
                saved = load_backup_config()
                self.assertTrue(saved["enabled"])
                self.assertEqual(saved["time"], "03:15")
                self.assertEqual(saved["retention"], 7)
                self.assertIsNone(saved["last_run_date"])


class SourceInspectionModuleTests(unittest.TestCase):
    def test_deployer_can_use_shared_public_path_normalizer(self):
        self.assertEqual(deployer_public_path_from_value("https://example.com/prod-api/"), "/prod-api")

    def test_detects_declared_java_version(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "pom.xml").write_text(
                "<project><properties><java.version>11</java.version></properties></project>",
                encoding="utf-8",
            )
            self.assertEqual(detect_java_version(directory), 11)

    def test_detects_frontend_api_and_public_base(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, ".env.production").write_text(
                "VITE_API_BASE_URL=/prod-api\nVITE_APP_BASE=/portal/\n",
                encoding="utf-8",
            )
            self.assertEqual(detect_frontend_api_routes(directory)["primary_path"], "/prod-api")
            self.assertEqual(detect_frontend_public_base(directory)["primary_path"], "/portal/")


class BuildPlanningModuleTests(unittest.TestCase):
    def test_deployer_uses_shared_architecture_analyzer(self):
        self.assertIs(analyze_repository_topology, architecture_analyze_repository_topology)

    def test_runtime_dependencies_distinguish_active_config_from_library(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "requirements.txt").write_text("redis\npymysql\n", encoding="utf-8")
            (root / ".env.production").write_text("REDIS_HOST=redis\n", encoding="utf-8")
            result = analyze_runtime_dependencies(directory)
            self.assertIn("Redis", result["required"])
            self.assertIn("MySQL", result["candidates"])

    def test_compose_discovery_prefers_repository_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "deploy").mkdir()
            nested = root / "deploy" / "compose.yml"
            nested.write_text("services: {}\n", encoding="utf-8")
            direct = root / "compose.yaml"
            direct.write_text("services: {}\n", encoding="utf-8")
            self.assertEqual(find_compose(root), direct)

    def test_multistage_fullstack_dockerfile_is_valid_single_container(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "frontend").mkdir()
            (root / "backend").mkdir()
            (root / "frontend" / "package.json").write_text(
                '{"scripts":{"build":"vite build"},"devDependencies":{"vite":"5"}}',
                encoding="utf-8",
            )
            (root / "backend" / "requirements.txt").write_text("fastapi", encoding="utf-8")
            (root / "Dockerfile").write_text(
                "FROM node:22 AS web\nCOPY frontend/package.json ./\nRUN npm run build\n"
                "FROM python:3.12\nCOPY backend/ ./\nCOPY --from=web /app/dist /app/frontend/dist\n"
                'CMD ["python", "-m", "server"]\n',
                encoding="utf-8",
            )
            topology = analyze_repository_topology(directory, "dockerfile", "Dockerfile")
            self.assertEqual(topology["errors"], [])
            self.assertIn("多阶段构建", topology["single_container_evidence"])

    def test_plain_container_does_not_hide_unhandled_fullstack_layout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "frontend").mkdir()
            (root / "backend").mkdir()
            (root / "frontend" / "package.json").write_text(
                '{"scripts":{"build":"vite build"},"devDependencies":{"vite":"5"}}',
                encoding="utf-8",
            )
            (root / "backend" / "requirements.txt").write_text("fastapi", encoding="utf-8")
            (root / "Dockerfile").write_text(
                'FROM python:3.12\nCOPY . .\nCMD ["python", "app.py"]\n',
                encoding="utf-8",
            )
            topology = analyze_repository_topology(directory, "dockerfile", "Dockerfile")
            self.assertTrue(topology["errors"])

    def test_compose_service_mapping_accepts_compose_document(self):
        services = {"web": {"image": "nginx"}}
        self.assertEqual(_compose_service_mapping({"services": services}), services)

    def test_compose_service_mapping_ignores_dockerfile_scalar(self):
        self.assertEqual(_compose_service_mapping("FROM node:22\nRUN npm ci"), {})

    def test_compose_service_mapping_ignores_invalid_services_type(self):
        self.assertEqual(_compose_service_mapping({"services": "web"}), {})

    def test_generated_dockerfile_validation_rejects_compose_yaml(self):
        self.assertTrue(valid_generated_dockerfile("FROM node:22\nRUN npm ci\n"))
        self.assertFalse(valid_generated_dockerfile("services:\n  web:\n    image: nginx\n"))

    def test_generated_dockerfile_normalization_is_stable(self):
        raw = "# syntax=docker/dockerfile:1\nFROM node:22\nRUN --mount=type=cache,target=/root/.npm corepack prepare pnpm@9 --activate\n"
        normalized = normalize_inline_dockerfile(raw)
        self.assertNotIn("--mount=type=cache", normalized)
        self.assertIn("pnpm@9.15.9", normalized)

    def test_code_fence_is_removed(self):
        self.assertEqual(strip_generated_code_fence("```dockerfile\nFROM alpine\n```"), "FROM alpine")


if __name__ == "__main__":
    unittest.main()
