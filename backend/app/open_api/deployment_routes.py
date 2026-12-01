"""Minimal deployment API for trusted external application systems."""

from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..database import get_db
from ..models import Deployment, OpenApiDeploymentJob, OpenApiProjectLink, Project, Role, SourceType, User
from ..project_setup import upload_source
from ..schemas import OpenApiDeploymentOut, OpenApiImageDeploymentIn
from .auth import require_open_api_token
from .deployment_service import default_node, linked_project, project_slug, run_archive_deployment
from .image_source import save_image_source, validate_image_reference


router = APIRouter()


def _owner(db: Session, token) -> User:
    user = db.get(User, token.created_by)
    if not user or not user.active or user.role not in {Role.admin, Role.deployer}:
        raise HTTPException(409, "该 Token 的创建用户不可用于发布，请重新创建 Token")
    return user


def _access(deployment) -> dict[str, str | None]:
    return {"public_url": deployment.access_url if deployment else None, "domain_url": None}


def _job_view(db: Session, job: OpenApiDeploymentJob, external_project_id: str) -> dict:
    deployment = db.get(Deployment, job.deployment_id) if job.deployment_id else None
    status, stage, error = job.status, job.stage, job.error
    if deployment:
        status = deployment.status.value
        stage = {"queued": "已进入发布队列", "running": "正在发布", "success": "发布成功", "failed": "发布失败", "stopped": "发布已停止"}.get(status, status)
        error = deployment.error or error
    return {
        "task_id": job.id, "external_project_id": external_project_id, "project_id": job.project_id,
        "status": status, "stage": stage, "error": error, "deployment_id": job.deployment_id,
        "release_id": deployment.release if deployment else None, "access": _access(deployment),
        "created_at": job.created_at, "updated_at": job.updated_at,
    }


@router.post("/api/open/v1/deployments", response_model=OpenApiDeploymentOut)
async def submit_archive_deployment(
    tasks: BackgroundTasks,
    external_project_id: str = Form(..., min_length=1, max_length=160),
    project_name: str = Form(..., min_length=1, max_length=120),
    archive: UploadFile = File(...),
    node_id: str | None = Form(default=None),
    db: Session = Depends(get_db),
    token=Depends(require_open_api_token),
):
    if not (archive.filename or "").lower().endswith(".zip"):
        raise HTTPException(400, "第一版开放部署仅接收 ZIP 源码包")
    external_project_id = external_project_id.strip()
    owner = _owner(db, token)
    node = default_node(db, node_id)
    link, project = linked_project(db, external_project_id)
    if link and not project:
        # Keep a stale linkage from blocking a recreated external project.
        db.delete(link)
        db.commit()
        link = None
    if not project:
        project = Project(
            name=project_name.strip(), slug=project_slug(external_project_id),
            source_type=SourceType.upload, owner_id=owner.id,
        )
        db.add(project)
        db.flush()
        link = OpenApiProjectLink(external_project_id=external_project_id, project_id=project.id)
        db.add(link)
        db.commit()
    else:
        project.name = project_name.strip()
        db.commit()
    # Reuse the browser upload path so ZIP safety and source-version retention
    # are exactly the same for external callers and human users.
    archive.filename = "source.zip"
    await upload_source(project.id, [archive], db=db, user=owner)
    job = OpenApiDeploymentJob(token_id=token.id, project_id=project.id, node_id=node.id)
    db.add(job)
    audit(db, owner, "open_api_submit", "open_api_deployment", job.id, f"{external_project_id} -> {project.name}")
    db.commit()
    db.refresh(job)
    tasks.add_task(run_archive_deployment, job.id, owner.id)
    return _job_view(db, job, external_project_id)


@router.post("/api/open/v1/image-deployments", response_model=OpenApiDeploymentOut)
def submit_image_deployment(
    body: OpenApiImageDeploymentIn,
    tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    token=Depends(require_open_api_token),
):
    """Deploy an already-built image without asking the caller for source code."""
    external_project_id = body.external_project_id.strip()
    owner = _owner(db, token)
    node = default_node(db, body.node_id)
    image = validate_image_reference(body.image)
    link, project = linked_project(db, external_project_id)
    if link and not project:
        db.delete(link)
        db.commit()
        link = None
    if not project:
        project = Project(
            name=body.project_name.strip(), slug=project_slug(external_project_id),
            source_type=SourceType.upload, owner_id=owner.id,
        )
        db.add(project)
        db.flush()
        link = OpenApiProjectLink(external_project_id=external_project_id, project_id=project.id)
        db.add(link)
    else:
        project.name = body.project_name.strip()
    save_image_source(project, image, body.container_port, body.environment)
    job = OpenApiDeploymentJob(token_id=token.id, project_id=project.id, node_id=node.id)
    db.add(job)
    audit(db, owner, "open_api_image_submit", "open_api_deployment", job.id, f"{external_project_id} -> {image}")
    db.commit()
    db.refresh(job)
    tasks.add_task(run_archive_deployment, job.id, owner.id)
    return _job_view(db, job, external_project_id)


@router.get("/api/open/v1/deployments/{task_id}", response_model=OpenApiDeploymentOut)
def read_open_deployment(task_id: str, db: Session = Depends(get_db), token=Depends(require_open_api_token)):
    job = db.get(OpenApiDeploymentJob, task_id)
    if not job or job.token_id != token.id:
        raise HTTPException(404, "部署任务不存在")
    link = db.scalar(select(OpenApiProjectLink).where(OpenApiProjectLink.project_id == job.project_id))
    if not link:
        raise HTTPException(404, "关联项目不存在")
    return _job_view(db, job, link.external_project_id)


@router.get("/api/open/v1/projects/{external_project_id}")
def read_open_project(external_project_id: str, db: Session = Depends(get_db), token=Depends(require_open_api_token)):
    link, project = linked_project(db, external_project_id.strip())
    if not link or not project:
        raise HTTPException(404, "项目不存在")
    job = db.scalar(select(OpenApiDeploymentJob).where(OpenApiDeploymentJob.project_id == project.id, OpenApiDeploymentJob.token_id == token.id).order_by(OpenApiDeploymentJob.created_at.desc()))
    if not job:
        raise HTTPException(404, "项目不属于当前 Token")
    return _job_view(db, job, link.external_project_id)
