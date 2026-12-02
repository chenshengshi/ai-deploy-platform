"""Materialise an externally built image as a small, platform-owned Compose source."""

from __future__ import annotations

import json
import re
import shutil
from datetime import datetime
from pathlib import Path

import yaml
from fastapi import HTTPException

from ..config import settings
from ..models import Project
from ..project_storage import project_root
from ..project_data.image_release import mark_image_release_ready


_IMAGE_REFERENCE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{2,499}$"
)
_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def validate_image_reference(value: str) -> str:
    image = value.strip()
    if not _IMAGE_REFERENCE.fullmatch(image) or "//" in image or ".." in image:
        raise HTTPException(400, "镜像地址格式无效")
    return image


def save_image_source(
    project: Project, image: str, container_port: int, environment: dict[str, str], archive_path: str = "",
) -> None:
    """Keep a generated Compose file as a normal upload-source revision.

    The deployment pipeline therefore retains its usual port allocation,
    verification, rollback and release-history behavior without special image
    execution paths.
    """
    if any(not _ENV_KEY.fullmatch(str(key)) for key in environment):
        raise HTTPException(400, "环境变量名称仅支持字母、数字和下划线，且不能以数字开头")
    root = project_root(project.id) / "source" / "image"
    staging = root / "image-staging"
    current = root / "current"
    versions = root / "versions"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, exist_ok=True)
    document = {
        "x-yunzhou-source-compose": True,
        "x-yunzhou-image-release": True,
        "x-yunzhou-entry-service": "app",
        "services": {
            "app": {
                "image": image,
                "expose": [str(container_port)],
                "environment": {str(key): str(value) for key, value in environment.items()},
            }
        },
    }
    (staging / "compose.yaml").write_text(yaml.safe_dump(document, allow_unicode=True, sort_keys=False), encoding="utf-8")
    (staging / ".yunzhou-image.json").write_text(json.dumps({
        "image": image, "container_port": container_port,
        "archive_path": archive_path,
        "created_at": datetime.now().isoformat(),
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    versions.mkdir(parents=True, exist_ok=True)
    if current.exists():
        current.rename(versions / datetime.now().strftime("%Y%m%d%H%M%S"))
    staging.rename(current)
    project.source_path = str(current)
    project.container_port = container_port
    # An image submission has no application source to inspect.  Mark it as
    # ready here instead of putting it on the normal AI/source-analysis queue.
    # The generated Compose file remains the sole executable release input.
    mark_image_release_ready(project)
    old_versions = sorted((entry for entry in versions.iterdir() if entry.is_dir()), key=lambda entry: entry.name, reverse=True)
    for obsolete in old_versions[3:]:
        shutil.rmtree(obsolete, ignore_errors=True)
