"""Deployment artifacts and logs, separated from program files and project source."""

from __future__ import annotations

import shutil
from pathlib import Path

from .config import settings


def release_files_path(deployment_id: str) -> Path:
    return Path(settings.platform_data_root) / "releases" / deployment_id


def release_log_path(deployment_id: str) -> Path:
    return Path(settings.platform_data_root) / "logs" / "releases" / f"{deployment_id}.log"


def readable_release_files_path(deployment_id: str) -> Path:
    """Return the new snapshot location, falling back only for old releases."""
    current = release_files_path(deployment_id)
    return current if current.is_dir() else legacy_release_files_path(deployment_id)


def legacy_release_files_path(deployment_id: str) -> Path:
    return Path(settings.upload_root) / "deployment-files" / deployment_id


def legacy_release_log_path(deployment_id: str) -> Path:
    return Path(settings.upload_root) / "deployment-logs" / f"{deployment_id}.log"


def remove_release_storage(deployment_id: str) -> None:
    shutil.rmtree(release_files_path(deployment_id), ignore_errors=True)
    release_log_path(deployment_id).unlink(missing_ok=True)
    # Clear records created by the older layout as well.
    shutil.rmtree(legacy_release_files_path(deployment_id), ignore_errors=True)
    legacy_release_log_path(deployment_id).unlink(missing_ok=True)


def remove_project_release_storage(deployment_ids: list[str]) -> None:
    for deployment_id in deployment_ids:
        remove_release_storage(deployment_id)
