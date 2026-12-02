from pathlib import Path

from ..release_storage import legacy_release_log_path, release_log_path


def deployment_log_path(deployment_id: str) -> Path:
    return release_log_path(deployment_id)


def read_deployment_log(deployment_id: str) -> str:
    """Return the authoritative append-only log, or an empty string."""
    try:
        path = deployment_log_path(deployment_id)
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="replace")
        legacy = legacy_release_log_path(deployment_id)
        return legacy.read_text(encoding="utf-8", errors="replace") if legacy.is_file() else ""
    except OSError:
        return ""


def append_deployment_log(deployment_id: str, content: str) -> None:
    """Append a log fragment without making deployment progress depend on disk I/O."""
    try:
        path = deployment_log_path(deployment_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(content)
    except OSError:
        pass
"""Deployment package component."""

