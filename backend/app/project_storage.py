"""Project-owned source storage outside the platform installation directory."""

from __future__ import annotations

import re
import shutil
import time
import uuid
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .models import Project

_SAFE_UPLOAD_ID = re.compile(r"^[a-zA-Z0-9_-]{1,80}$")


def project_root(project_id: str) -> Path:
    return Path(settings.platform_data_root) / "projects" / project_id


def source_root(project_id: str) -> Path:
    return project_root(project_id) / "source"


def incoming_source_root(project_id: str, upload_id: str) -> Path:
    if not _SAFE_UPLOAD_ID.fullmatch(upload_id):
        raise ValueError("上传会话标识不合法")
    return source_root(project_id) / ".incoming" / upload_id


def start_source_upload(project_id: str, upload_id: str, append: bool) -> Path:
    target = incoming_source_root(project_id, upload_id)
    if not append:
        shutil.rmtree(target, ignore_errors=True)
    target.mkdir(parents=True, exist_ok=True)
    return target


def discard_source_upload(project_id: str, upload_id: str) -> None:
    shutil.rmtree(incoming_source_root(project_id, upload_id), ignore_errors=True)


def commit_source_version(project_id: str, upload_id: str) -> Path:
    """Move an accepted upload into its immutable project version directory."""
    incoming = incoming_source_root(project_id, upload_id)
    if not incoming.is_dir():
        raise FileNotFoundError("未找到待确认的源码")
    versions = source_root(project_id) / "versions"
    versions.mkdir(parents=True, exist_ok=True)
    version = versions / f"{datetime.now().strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}"
    incoming.rename(version)
    incoming.parent.rmdir() if not any(incoming.parent.iterdir()) else None
    old_versions = sorted((path for path in versions.iterdir() if path.is_dir()), key=lambda path: path.name, reverse=True)
    for obsolete in old_versions[3:]:
        shutil.rmtree(obsolete, ignore_errors=True)
    return version


def remove_project_storage(project_id: str) -> None:
    """Remove only the project's owned data; never touch platform code/data."""
    shutil.rmtree(project_root(project_id), ignore_errors=True)
    # Compatibility for projects created before project data left /data/uploads.
    shutil.rmtree(Path(settings.upload_root) / project_id, ignore_errors=True)


def migrate_legacy_project_storage(db: Session) -> int:
    """Move still-referenced legacy project files out of the program volume.

    Earlier releases stored each project's source tree below ``/data/uploads``
    (a volume owned by the platform installation).  Keep its directory shape
    below a ``legacy`` namespace so stored source paths remain valid after the
    move.  Only project IDs present in the database are considered; unlinked
    legacy directories are intentionally left for the separate orphan cleanup.
    """
    moved = 0
    legacy_base = Path(settings.upload_root)
    for project in db.scalars(select(Project)).all():
        legacy = legacy_base / project.id
        if not legacy.is_dir():
            continue
        target = project_root(project.id) / "legacy"
        if target.exists():
            # Never merge two source trees implicitly.  A previously completed
            # migration already owns the new location, so leave the duplicate
            # for an explicit operator review instead of risking data loss.
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        old_source = Path(project.source_path) if project.source_path else None
        try:
            relative = old_source.relative_to(legacy) if old_source else None
            shutil.move(str(legacy), str(target))
        except (OSError, ValueError):
            continue
        if relative is not None:
            project.source_path = str(target / relative)
        moved += 1
    if moved:
        db.commit()
    return moved


def cleanup_abandoned_source_uploads(max_age_seconds: int = 3600) -> int:
    """Remove interrupted, unconfirmed uploads kept inside each project only."""
    projects = Path(settings.platform_data_root) / "projects"
    cutoff = time.time() - max(60, max_age_seconds)
    removed = 0
    if not projects.is_dir():
        return removed
    for incoming_root in projects.glob("*/source/.incoming"):
        for upload in incoming_root.iterdir() if incoming_root.is_dir() else []:
            try:
                if upload.is_dir() and upload.stat().st_mtime < cutoff:
                    shutil.rmtree(upload, ignore_errors=True)
                    removed += 1
            except OSError:
                continue
    return removed
