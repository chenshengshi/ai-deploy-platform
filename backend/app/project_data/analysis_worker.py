"""Durable background execution for project source analysis."""

import json
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

from ..audit import audit
from ..database import SessionLocal
from ..models import Project, SourceType, User
from .integration_analysis import (
    _source_workspace_metadata,
    analyze_project_integrations_service,
    remember_analysis_outcome,
)
from .image_release import mark_image_release_ready


def run_project_integration_analysis(item_id: str, user_id: str) -> None:
    """Run one analysis job and persist an actionable state for the UI."""
    with SessionLocal() as db:
        item = db.get(Project, item_id)
        user = db.get(User, user_id)
        if not item or not user:
            return
        # A generated image Compose is already an executable release plan.
        # This also repairs image submissions created by older platform
        # versions which were accidentally left in the source-analysis queue.
        if mark_image_release_ready(item):
            db.commit()
            return
        queued_state = item.source_analysis or {}
        previous_error = str(queued_state.get("previous_error") or queued_state.get("error") or "")
        retry_count = int(queued_state.get("retry_count") or 0)
        workspace_path, repository_cache_path = _source_workspace_metadata(item)
        item.integration_analysis_json = json.dumps({
            "status": "running", "phase": "pulling", "progress": 15,
            "summary": "正在拉取 Git 仓库。" if item.source_type == SourceType.git else "正在读取上传源码。",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "workspace_path": workspace_path,
            "repository_cache_path": repository_cache_path,
            "branch": item.git_branch or "默认分支",
            "previous_error": previous_error,
            "retry_count": retry_count,
        }, ensure_ascii=False)
        db.commit()
        try:
            analyze_project_integrations_service(item_id, db, user)
            item = db.get(Project, item_id)
            result = item.source_analysis if item else {}
            preflight = (result or {}).get("preflight") or {}
            if preflight.get("status") == "execution_failed":
                execution = preflight.get("execution") or {}
                remember_analysis_outcome(db, str(execution.get("error") or "真实预演失败"), False)
            elif previous_error:
                remember_analysis_outcome(db, previous_error, True)
        except Exception as exc:
            db.rollback()
            item = db.get(Project, item_id)
            if not item:
                return
            detail = exc.detail if isinstance(exc, HTTPException) else str(exc)
            previous = item.source_analysis or {}
            detail_text = str(detail)[:500]
            normalized = detail_text.lower()
            recoverable = any(token in normalized for token in (
                "timed out", "timeout", "read operation timed out", "connect error",
                "connection reset", "temporarily unavailable", "remote protocol",
                "ai 源码分析暂不可用", "502", "503", "504",
            ))
            attempt = int(previous.get("retry_count") or retry_count or 0)
            if recoverable and attempt < 3:
                next_attempt = attempt + 1
                delay_seconds = 15 * next_attempt
                item.integration_analysis_json = json.dumps({
                    **previous, "status": "queued", "phase": "queued", "progress": 10,
                    "summary": f"AI 分析暂时未响应，{delay_seconds} 秒后自动重试（{next_attempt}/3）。",
                    "error": detail_text, "previous_error": detail_text,
                    "retry_count": next_attempt,
                    "next_retry_at": (datetime.now(timezone.utc) + timedelta(seconds=delay_seconds)).isoformat(),
                }, ensure_ascii=False)
                audit(db, user, "analyze_integrations_retry", "project", item.id, f"{next_attempt}/3: {detail_text[:800]}")
            else:
                item.integration_analysis_json = json.dumps({
                    **previous, "status": "failed", "phase": "failed", "progress": 100,
                    "summary": "源码处理未完成", "error": detail_text,
                    "retry_count": attempt,
                    "finished_at": datetime.now(timezone.utc).isoformat(),
                }, ensure_ascii=False)
                audit(db, user, "analyze_integrations_failed", "project", item.id, detail_text[:1000])
                remember_analysis_outcome(db, detail_text, False)
            db.commit()
