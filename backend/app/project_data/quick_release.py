"""One-click project version refresh.

This is deliberately a small orchestration boundary: it reuses the normal
source analyser and the normal release queue instead of creating a second
deployment implementation.  A running release is never overwritten here.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import require
from ..database import SessionLocal, get_db
from ..models import DeployStatus, Deployment, Node, Project, Role, SourceType, User
from ..schemas import DeployIn, QuickReleaseIn, QuickReleaseOut
from .analysis_worker import run_project_integration_analysis

router = APIRouter()


def enqueue_project_release(item_id: str, user_id: str, node_id: str) -> None:
    """Create the normal deployment after source analysis has succeeded."""
    with SessionLocal() as db:
        project = db.get(Project, item_id)
        user = db.get(User, user_id)
        if not project or not user:
            return
        result = project.source_analysis or {}
        if result.get("phase") != "completed":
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


def mark_quick_release_failed(item_id: str, node_id: str, message: str) -> None:
    with SessionLocal() as db:
        project = db.get(Project, item_id)
        if not project:
            return
        result = project.source_analysis or {}
        result["quick_release"] = {
            "status": "failed",
            "node_id": node_id,
            "error": message[:500],
            "summary": "源码分析未通过，新版本未发布；当前线上版本未受影响。",
            "finished_at": datetime.now(timezone.utc).isoformat(),
        }
        project.integration_analysis_json = json.dumps(result, ensure_ascii=False)
        db.commit()


def run_project_quick_release(item_id: str, user_id: str, node_id: str) -> None:
    """Analyse refreshed source, then enqueue the standard deployment."""
    run_project_integration_analysis(item_id, user_id)
    enqueue_project_release(item_id, user_id, node_id)


def continue_project_quick_release(item_id: str, user_id: str, node_id: str) -> None:
    """Attach one-click release to an analysis job that is already running."""
    for _ in range(900):
        with SessionLocal() as db:
            project = db.get(Project, item_id)
            if not project:
                return
            result = project.source_analysis or {}
            phase = result.get("phase") or result.get("status")
            if phase == "completed":
                break
            if phase == "failed":
                mark_quick_release_failed(item_id, node_id, str(result.get("error") or "源码分析失败"))
                return
        time.sleep(2)
    else:
        mark_quick_release_failed(item_id, node_id, "等待源码分析超时")
        return
    enqueue_project_release(item_id, user_id, node_id)


@router.post("/api/projects/{item_id}/quick-release", response_model=QuickReleaseOut)
def queue_project_quick_release(
    item_id: str,
    tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(require(Role.admin, Role.deployer)),
    body: QuickReleaseIn = QuickReleaseIn(),
):
    project = db.get(Project, item_id)
    if not project:
        raise HTTPException(404, "项目不存在")
    # A version update is not migration. Always reuse the server that first
    # proved this project deployable, so existing managed data remains in
    # place and no accidental cross-node data copy can happen.
    # A deliberately stopped version was successfully deployed before it was
    # stopped.  It remains a valid update target; only never-published and
    # failed-only projects must go through their first deployment flow.
    first_success = db.scalar(select(Deployment).where(
        Deployment.project_id == project.id,
        Deployment.status.in_((DeployStatus.success, DeployStatus.stopped)),
        Deployment.release.is_not(None),
    ).order_by(Deployment.created_at.asc()).limit(1))
    target_node_id = first_success.node_id if first_success else body.node_id
    node = db.get(Node, target_node_id) if target_node_id else None
    if not node:
        raise HTTPException(409, "项目尚未完成首次发布，请先从项目详情选择服务器完成首次部署")
    if project.source_type == SourceType.upload and not project.source_path:
        raise HTTPException(409, "请先上传新版本源码，再开始发布")
    state = project.source_analysis or {}
    if state.get("phase") in {"queued", "pulling", "analyzing", "running"}:
        state["quick_release"] = {
            "status": "analyzing",
            "node_id": node.id,
            "summary": "已有源码分析正在后台继续，完成后将自动发布新版本。",
        }
        project.integration_analysis_json = json.dumps(state, ensure_ascii=False)
        db.commit()
        tasks.add_task(continue_project_quick_release, project.id, user.id, node.id)
        return QuickReleaseOut(
            project_id=project.id,
            node_id=node.id,
            status="queued",
            summary="正在沿用已有源码分析；完成后将自动发布，当前线上版本保持不变。",
        )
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
