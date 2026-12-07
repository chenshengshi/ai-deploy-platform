"""Small, deterministic facts about a Dockerfile's build/cache behaviour."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path


_MANIFEST_NAMES = ("package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock")


def build_capability(root: Path, dockerfile: Path) -> dict:
    """Describe whether the selected Dockerfile can reuse classic Docker layers."""
    text = dockerfile.read_text(encoding="utf-8", errors="ignore") if dockerfile.is_file() else ""
    flattened = re.sub(r"\\\s*\r?\n\s*", " ", text)
    lower = flattened.lower()
    has_node_build = bool(re.search(r"\b(?:npm|pnpm|yarn)\s+(?:ci|install|run\s+build|build)\b", lower))
    install = re.search(r"\b(?:npm\s+(?:ci|install)|pnpm\s+(?:install|i)|yarn\s+(?:install|build))\b", lower)
    manifest_copy = re.search(r"(?im)^\s*copy\s+[^\n]*(?:package(?:\*|[-\w]*)\.json|pnpm-lock\.yaml|yarn\.lock)", flattened)
    broad_copy = re.search(r"(?im)^\s*copy\s+(?:--[^\s]+\s+)*\.\s+\.?/?.*$", flattened)
    cache_reusable = bool(has_node_build and install and manifest_copy and manifest_copy.start() < install.start() and (not broad_copy or broad_copy.start() > install.start()))
    has_custom_build = bool(re.search(r"\b(?:node|npm|pnpm|yarn)\s+(?:scripts/|run\s+\w+|build)\b", lower))
    inputs: dict[str, str] = {"dockerfile": hashlib.sha256(text.encode("utf-8")).hexdigest()}
    for name in _MANIFEST_NAMES:
        for path in sorted(root.rglob(name)):
            if any(part in {"node_modules", ".git", "dist", "build"} for part in path.parts):
                continue
            try:
                inputs[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                continue
    fingerprint = hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if cache_reusable:
        summary, mode = "项目 Dockerfile 已按锁文件分层安装依赖，可复用经典 Docker 依赖层缓存", "docker_layer_reusable"
    elif has_node_build:
        summary, mode = "项目 Dockerfile 自带 Node 构建，但依赖层会随源码复制失效；保留平台预构建缓存", "docker_layer_fragile"
    else:
        summary, mode = "项目 Dockerfile 未包含可识别的 Node 依赖构建层", "docker_native"
    return {"version": 1, "fingerprint": fingerprint, "mode": mode, "summary": summary, "dockerfile": dockerfile.name, "has_custom_build": has_custom_build}
