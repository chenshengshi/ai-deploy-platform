import tempfile
import unittest
from pathlib import Path

from app.deployment.build_capabilities import build_capability


class BuildCapabilityTests(unittest.TestCase):
    def test_detects_reusable_node_dependency_layer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "package.json").write_text('{"scripts":{"build":"vite build"}}')
            (root / "package-lock.json").write_text('{}')
            dockerfile = root / ".yunzhou.ai.Dockerfile"
            dockerfile.write_text("FROM node:22 AS build\nCOPY package*.json ./\nRUN npm ci\nCOPY . .\nRUN npm run build\n")
            self.assertEqual(build_capability(root, dockerfile)["mode"], "docker_layer_reusable")

    def test_marks_copy_all_before_install_as_fragile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "package.json").write_text('{"scripts":{"build":"vite build"}}')
            dockerfile = root / ".yunzhou.ai.Dockerfile"
            dockerfile.write_text("FROM node:22\nCOPY . .\nRUN npm install && npm run build\n")
            self.assertEqual(build_capability(root, dockerfile)["mode"], "docker_layer_fragile")
