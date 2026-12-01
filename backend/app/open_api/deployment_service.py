"""Background orchestration for an archive submitted by a trusted caller."""

from __future__ import annotations

import hashlib
import json
import shlex
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import select

from ..database import SessionLocal
from ..deployment.release_routes import deploy_from_open_api
from ..models import Node, OpenApiDeploymentJob, OpenApiProjectLink, Project, User
from ..project_data.integration_analysis import analyze_project_integrations_service
from ..schemas import DeployIn
from ..ssh import SSHNode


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
            image_metadata = _image_metadata(project)
            archive_path = str(image_metadata.get("archive_path") or "")
            if archive_path:
                job.status, job.stage = "uploading", "正在导入镜像"
                db.commit()
                _load_image_on_node(db.get(Node, job.node_id), archive_path, job.id)
            job.status, job.stage = "analyzing", "正在分析源码"
            db.commit()
            analysis = analyze_project_integrations_service(project.id, db, user)
            if str(analysis.get("status") or "") != "completed":
                raise HTTPException(422, str(analysis.get("summary") or "源码分析未完成"))
            project = db.get(Project, project.id)
            job.status, job.stage = "queued", "正在加入发布队列"
            db.commit()
            deployment = deploy_from_open_api(
                project.id,
                DeployIn(node_id=job.node_id),
                db,
                user,
                publisher_label=project.external_source_name,
            )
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


def _image_metadata(project: Project) -> dict:
    if not project.source_path:
        return {}
    path = Path(project.source_path) / ".yunzhou-image.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _load_image_on_node(node: Node | None, archive_path: str, job_id: str) -> None:
    source = Path(archive_path)
    if not node or not source.is_file():
        raise RuntimeError("镜像包不存在或目标服务器不可用")
    remote = f"/tmp/yunzhou-image-{job_id}.tar"
    with SSHNode(node) as ssh:
        try:
            ssh.upload_file(str(source), remote)
            code, output = ssh.run(f"docker load -i {shlex.quote(remote)} && rm -f {shlex.quote(remote)}", timeout=3600)
            if code:
                raise RuntimeError("镜像导入失败：" + output[-1600:])
        finally:
            ssh.run(f"rm -f {shlex.quote(remote)}", timeout=30)


def linked_project(db, external_project_id: str) -> tuple[OpenApiProjectLink | None, Project | None]:
    link = db.scalar(select(OpenApiProjectLink).where(OpenApiProjectLink.external_project_id == external_project_id))
    return link, (db.get(Project, link.project_id) if link else None)
