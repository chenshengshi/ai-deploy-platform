"""Background orchestration for an archive submitted by a trusted caller."""

from __future__ import annotations

import hashlib

from fastapi import HTTPException
from sqlalchemy import select

from ..database import SessionLocal
from ..deployment.release_routes import deploy
from ..models import Node, OpenApiDeploymentJob, OpenApiProjectLink, Project, User
from ..project_data.integration_analysis import analyze_project_integrations_service
from ..schemas import DeployIn


def project_slug(external_project_id: str) -> str:
    # The external identity can contain Chinese or spaces. Keep the platform
    # slug predictable and safe without asking the caller to invent another id.
    return "studio-" + hashlib.sha256(external_project_id.encode("utf-8")).hexdigest()[:16]


def default_node(db, requested_node_id: str | None) -> Node:
    if requested_node_id:
        node = db.get(Node, requested_node_id)
        if node and node.enabled:
            return node
        raise HTTPException(404, "目标发布服务器不可用")
    node = db.scalar(select(Node).where(Node.enabled.is_(True), Node.name == "云舟"))
    node = node or db.scalar(select(Node).where(Node.enabled.is_(True)).order_by(Node.created_at))
    if not node:
        raise HTTPException(409, "云舟当前没有可用发布服务器")
    return node


def run_archive_deployment(job_id: str, user_id: str) -> None:
    """Analyse first, then enqueue the normal deployment pipeline.

    No source mutation is performed here: uploaded files are analysed and
    deployed by the same safe route used by the browser UI.
    """
    with SessionLocal() as db:
        job = db.get(OpenApiDeploymentJob, job_id)
        if not job:
            return
        project, user = db.get(Project, job.project_id), db.get(User, user_id)
        if not project or not user:
            job.status, job.stage, job.error = "failed", "初始化失败", "关联项目或发布用户不存在"
            db.commit()
            return
        try:
            job.status, job.stage = "analyzing", "正在分析源码"
            db.commit()
            analysis = analyze_project_integrations_service(project.id, db, user)
            if str(analysis.get("status") or "") != "completed":
                raise HTTPException(422, str(analysis.get("summary") or "源码分析未完成"))
            project = db.get(Project, project.id)
            job.status, job.stage = "queued", "正在加入发布队列"
            db.commit()
            deployment = deploy(project.id, DeployIn(node_id=job.node_id), db, user)
            job.deployment_id = deployment.id
            job.status, job.stage = "queued", "已进入发布队列"
            db.commit()
        except Exception as exc:
            db.rollback()
            job = db.get(OpenApiDeploymentJob, job_id)
            if job:
                detail = exc.detail if isinstance(exc, HTTPException) else str(exc)
                job.status, job.stage, job.error = "failed", "处理失败", str(detail)[:2000]
                db.commit()


def linked_project(db, external_project_id: str) -> tuple[OpenApiProjectLink | None, Project | None]:
    link = db.scalar(select(OpenApiProjectLink).where(OpenApiProjectLink.external_project_id == external_project_id))
    return link, (db.get(Project, link.project_id) if link else None)
