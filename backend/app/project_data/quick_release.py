"""One-click project version refresh.

This is deliberately a small orchestration boundary: it reuses the normal
source analyser and the normal release queue instead of creating a second
deployment implementation.  A running release is never overwritten here.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy.orm import Session

from ..auth import require
from ..database import SessionLocal, get_db
from ..models import Node, Project, Role, SourceType, User
from ..schemas import DeployIn, QuickReleaseIn, QuickReleaseOut
from .analysis_worker import run_project_integration_analysis

router = APIRouter()


def run_project_quick_release(item_id: str, user_id: str, node_id: str) -> None:
    """Analyse the refreshed source, then enqueue the standard deployment."""
    run_project_integration_analysis(item_id, user_id)
    with SessionLocal() as db:
        project = db.get(Project, item_id)
        user = db.get(User, user_id)
        if not project or not user:
            return
        result = project.source_analysis or {}
        preflight = result.get("preflight") or {}
        if result.get("phase") != "completed" or preflight.get("status") == "execution_failed":
            return
        try:
            # Import lazily to keep project-data and deployment modules
            # independent during application startup.
            from ..deployment.release_routes import deploy

            release = deploy(project.id, DeployIn(node_id=node_id), db=db, user=user)
            result = project.source_analysis or result
            result["quick_release"] = {
                "status": "queued",
                "node_id": node_id,
                "deployment_id": release.id,
                "summary": "源码已更新并完成分析，新的发布版本已进入队列；当前线上版本继续运行。",
                "queued_at": datetime.now(timezone.utc).isoformat(),
            }
            project.integration_analysis_json = json.dumps(result, ensure_ascii=False)
            db.commit()
        except Exception as exc:
            db.rollback()
            project = db.get(Project, item_id)
            if not project:
                return
            result = project.source_analysis or {}
            result["quick_release"] = {
                "status": "failed",
                "node_id": node_id,
                "error": str(getattr(exc, "detail", exc))[:500],
                "summary": "源码分析已完成，但新版本未能进入发布队列；当前线上版本未受影响。",
                "finished_at": datetime.now(timezone.utc).isoformat(),
            }
            project.integration_analysis_json = json.dumps(result, ensure_ascii=False)
            db.commit()


@router.post("/api/projects/{item_id}/quick-release", response_model=QuickReleaseOut)
def queue_project_quick_release(
    item_id: str,
    body: QuickReleaseIn,
    tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(require(Role.admin, Role.deployer)),
):
    project = db.get(Project, item_id)
    node = db.get(Node, body.node_id)
    if not project or not node:
        raise HTTPException(404, "项目或目标服务器不存在")
    if project.source_type == SourceType.upload and not project.source_path:
        raise HTTPException(409, "请先上传新版本源码，再开始发布")
    state = project.source_analysis or {}
    if state.get("phase") in {"queued", "pulling", "analyzing", "preflight", "running"}:
        raise HTTPException(409, "已有源码分析正在进行，请等待完成后再更新版本")
    project.integration_analysis_json = json.dumps({
        "status": "queued",
        "phase": "queued",
        "progress": 5,
        "summary": "正在拉取新版本并重新分析；当前线上版本不会中断。" if project.source_type == SourceType.git else "新版本源码已收到，正在重新分析；当前线上版本不会中断。",
        "queued_at": datetime.now(timezone.utc).isoformat(),
        "quick_release": {"status": "analyzing", "node_id": node.id},
    }, ensure_ascii=False)
    db.commit()
    tasks.add_task(run_project_quick_release, project.id, user.id, node.id)
    return QuickReleaseOut(
        project_id=project.id,
        node_id=node.id,
        status="queued",
        summary="新版本已进入分析和发布流程；验证成功后才会切换，当前线上版本保持不变。",
    )
