import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from app.deployment.build_context import ensure_context_ignore, ensure_generated_copy_inputs
from app.deployment.build_repairs import apply_dockerfile_text_repairs
from app.deployment.build_execution import _pin_staged_nginx_dockerfiles
from app.chat.deployment_followup import _copy_failure_diagnosis


class DeploymentBuildRepairTests(unittest.TestCase):
    def apply(self, text: str, error: str = "") -> tuple[str, list[str]]:
        return apply_dockerfile_text_repairs(
            text,
            error,
            nginx_image="nginx:1.30.6-alpine",
        )

    def test_pins_moving_nginx_runtime(self):
        repaired, rules = self.apply("FROM nginx:alpine\n")
        self.assertEqual(repaired, "FROM nginx:1.30.6-alpine\n")
        self.assertIn("pin_nginx_runtime", rules)

    def test_pins_all_staged_nginx_dockerfiles_without_rewriting_commands(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Dockerfile").write_text(
                "FROM nginx:alpine\nCOPY dist/ /usr/share/nginx/html/\n",
                encoding="utf-8",
            )
            (root / ".yunzhou.web.Dockerfile").write_text(
                "FROM nginx:latest\nCMD [\"nginx\", \"-g\", \"daemon off;\"]\n",
                encoding="utf-8",
            )
            changed = _pin_staged_nginx_dockerfiles(root, "nginx:1.30.3-alpine")
            self.assertEqual(set(changed), {"Dockerfile", ".yunzhou.web.Dockerfile"})
            self.assertIn("FROM nginx:1.30.3-alpine", (root / "Dockerfile").read_text())
            self.assertIn("CMD [\"nginx\", \"-g\", \"daemon off;\"]", (root / ".yunzhou.web.Dockerfile").read_text())

    def test_strips_only_buildkit_cache_prefix(self):
        repaired, rules = self.apply(
            "FROM node:22\nRUN --mount=type=cache,target=/root/.npm npm ci\n"
        )
        self.assertIn("RUN npm ci", repaired)
        self.assertIn("strip_buildkit_cache_mount", rules)

    def test_missing_optional_public_copy_is_removed_with_exact_evidence(self):
        dockerfile = (
            "FROM node:22 AS build\n"
            "FROM node:22\n"
            "COPY --from=build /app/public ./public\n"
            "COPY --from=build /app/dist ./dist\n"
        )
        repaired, rules = self.apply(
            dockerfile,
            "COPY failed: stat /app/public: file does not exist",
        )
        self.assertNotIn("/app/public", repaired)
        self.assertIn("/app/dist", repaired)
        self.assertIn("remove_missing_optional_stage_copy", rules)

    def test_missing_required_dist_copy_is_never_removed(self):
        dockerfile = "COPY --from=build /app/dist ./dist\n"
        repaired, rules = self.apply(
            dockerfile,
            "COPY failed: stat /app/dist: file does not exist",
        )
        self.assertEqual(repaired, dockerfile)
        self.assertNotIn("remove_missing_optional_stage_copy", rules)

    def test_maven_multimodule_lookup_requires_matching_failure(self):
        dockerfile = (
            "RUN find target -name '*.jar' ! -name 'original-*' -type f | "
            "head -n 1\n"
        )
        unchanged, _ = self.apply(dockerfile)
        repaired, rules = self.apply(
            dockerfile,
            "find: 'target': No such file or directory",
        )
        self.assertEqual(unchanged, dockerfile)
        self.assertIn("*/target/*.jar", repaired)
        self.assertIn("repair_maven_module_artifact_lookup", rules)

    def test_runtime_dist_copy_is_reincluded_after_late_context_rewrite(self):
        """A late runtime Dockerfile must override the broad dist ignore."""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "web" / "dist").mkdir(parents=True)
            (root / "web" / "dist" / "index.html").write_text("ok", encoding="utf-8")
            dockerfile = root / ".yunzhou.web.runtime.Dockerfile"
            dockerfile.write_text(
                "FROM nginx:1.30.6-alpine\nCOPY web/dist/ /usr/share/nginx/html/\n",
                encoding="utf-8",
            )
            ensure_context_ignore(root)

            added = ensure_generated_copy_inputs(root, dockerfile)
            rules = (root / ".dockerignore").read_text(encoding="utf-8").splitlines()

            self.assertIn("!web/dist", added)
            self.assertIn("!web/dist/**", rules)
            self.assertGreater(rules.index("!web/dist/**"), rules.index("web/dist"))

    def test_repository_dockerfile_dist_copy_is_reincluded_after_context_hardening(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "dist").mkdir()
            dockerfile = root / "Dockerfile"
            dockerfile.write_text("FROM nginx:alpine\nCOPY dist/ /usr/share/nginx/html/\n", encoding="utf-8")
            ensure_context_ignore(root)
            added = ensure_generated_copy_inputs(root, dockerfile)
            rules = (root / ".dockerignore").read_text(encoding="utf-8").splitlines()
        self.assertIn("!dist/**", rules)
        self.assertGreater(rules.index("!dist/**"), rules.index("dist"))
        self.assertIn("!dist/**", added)

    def test_copy_failure_from_repository_dockerfile_is_source_issue(self):
        result = _copy_failure_diagnosis(
            '[AI规划] {"build_file":"Dockerfile"}\n'
            "Step 2/3 : COPY dist/ /usr/share/nginx/html/\n"
            "COPY failed: file not found in build context or excluded by .dockerignore: stat dist/: file does not exist"
        )
        self.assertEqual(result["scope"], "source")
        self.assertIn("dist", result["summary"])
        self.assertFalse(result["retry_safe"])

    def test_copy_failure_from_generated_dockerfile_can_retry_platform_fix(self):
        result = _copy_failure_diagnosis(
            "平台生成 .yunzhou.ai.Dockerfile\n"
            "COPY failed: file not found in build context or excluded by .dockerignore: stat web/dist/: file does not exist"
        )
        self.assertEqual(result["scope"], "platform")
        self.assertTrue(result["retry_safe"])

    def test_copy_failure_existing_artifact_is_context_issue(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "dist").mkdir()
            result = _copy_failure_diagnosis(
                "[AI规划] {\"build_file\":\"Dockerfile\"}\n"
                "COPY failed: file not found in build context or excluded by .dockerignore: stat dist/: file does not exist",
                str(root),
            )
        self.assertEqual(result["scope"], "platform")
        self.assertTrue(result["retry_safe"])
        self.assertIn("已存在", result["summary"])

    def test_copy_failure_existing_artifact_excluded_by_dockerignore_is_source_config(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "dist").mkdir()
            (root / ".dockerignore").write_text("dist/\n", encoding="utf-8")
            result = _copy_failure_diagnosis(
                "COPY failed: file not found in build context or excluded by .dockerignore: stat dist/: file does not exist",
                str(root),
            )
        self.assertEqual(result["scope"], "source")
        self.assertFalse(result["retry_safe"])
        self.assertIn("dockerignore", result["summary"])


if __name__ == "__main__":
    unittest.main()
