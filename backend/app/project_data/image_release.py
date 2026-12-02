"""State helpers for pre-built images submitted through the open interface."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from ..models import Project


def image_release_metadata(project: Project) -> dict:
    """Return the platform-owned image manifest, never inspecting app source."""
    if not project.source_path:
        return {}
    try:
        value = json.loads((Path(project.source_path) / ".yunzhou-image.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) and value.get("image") else {}


def mark_image_release_ready(project: Project) -> bool:
    """Persist a terminal, image-specific source state when applicable."""
    metadata = image_release_metadata(project)
    if not metadata:
        return False
    project.release_strategy = "source_compose"
    project.integration_analysis_json = json.dumps({
        "status": "completed",
        "phase": "completed",
        "progress": 100,
        "summary": "镜像已校验，等待发布。",
        "deployment_kind": "image",
        "image": str(metadata["image"]),
        "container_port": int(metadata.get("container_port") or project.container_port or 80),
        "build_file": "compose.yaml",
        "finished_at": datetime.now(timezone.utc).isoformat(),
    }, ensure_ascii=False)
    return True
