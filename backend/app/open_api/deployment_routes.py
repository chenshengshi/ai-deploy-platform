"""Minimal deployment API for trusted external application systems."""

from __future__ import annotations

import json
import tarfile
import uuid
from pathlib import Path
from datetime import datetime

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..database import get_db
from ..config import settings
from ..models import Deployment, OpenApiDeploymentJob, OpenApiProjectLink, Project, Role, SourceType, User
from ..project_setup import upload_source
from ..project_storage import project_root
from ..project_data.deletion import delete_project
from ..schemas import OpenApiDeploymentOut, OpenApiImageDeploymentIn
from .auth import require_open_api_token
from .deployment_service import default_node, linked_project, project_slug, run_archive_deployment, run_source_deployment
from .image_source import save_image_source, validate_image_reference


router = APIRouter()


async def _save_image_archive(project_id: str, archive: UploadFile) -> tuple[str, str]:
    name = (archive.filename or "image.tar").lower()
    if not name.endswith((".tar", ".tar.gz", ".tgz")):
        raise HTTPException(400, "镜像包应为 docker save 生成的 .tar 或 .tar.gz 文件")
    root = project_root(project_id) / "image-archives"
    root.mkdir(parents=True, exist_ok=True)
    suffix = ".tar.gz" if name.endswith((".tar.gz", ".tgz")) else ".tar"
    path = root / f"{datetime.now().strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}{suffix}"
    total, limit = 0, 10 * 1024 * 1024 * 1024
    with path.open("wb") as handle:
        while chunk := await archive.read(1024 * 1024):
            total += len(chunk)
            if total > limit:
                handle.close()
                path.unlink(missing_ok=True)
                raise HTTPException(413, "镜像包超过 10 GB")
            handle.write(chunk)
    try:
        with tarfile.open(path, "r:*") as bundle:
            member = bundle.getmember("manifest.json")
            if member.size > 2 * 1024 * 1024:
                raise ValueError("manifest 过大")
            manifest_file = bundle.extractfile(member)
            if manifest_file is None:
                raise ValueError("缺少 manifest")
            manifest = json.loads(manifest_file.read().decode("utf-8"))
        tags = manifest[0].get("RepoTags") if isinstance(manifest, list) and manifest and isinstance(manifest[0], dict) else []
        image = str((tags or [""])[0]).strip()
        if not image:
            raise ValueError("未包含镜像标签")
    except (OSError, tarfile.TarError, KeyError, ValueError, json.JSONDecodeError) as exc:
        path.unlink(missing_ok=True)
        raise HTTPException(400, "镜像包不是有效的 docker save 导出文件") from exc
    # Image archives can be large. Keep only the current source archive and
    # two rollback candidates, matching ordinary uploaded-source retention.
    archives = sorted(root.glob("*.tar*"), key=lambda item: item.stat().st_mtime, reverse=True)
    for obsolete in archives[3:]:
        obsolete.unlink(missing_ok=True)
    return str(path), validate_image_reference(image)


def _owner(db: Session, token) -> User:
    user = db.get(User, token.created_by)
    if not user or not user.active or user.role not in {Role.admin, Role.deployer}:
        raise HTTPException(409, "该 Token 的创建用户不可用于发布，请重新创建 Token")
    return user


def _ensure_project_name_available(db: Session, project_name: str, current_project_id: str | None = None) -> str:
    """Keep open-API project names consistent with browser-created projects."""
    normalized_name = project_name.strip()
    query = select(Project.id).where(func.lower(Project.name) == normalized_name.casefold())
    if current_project_id:
        query = query.where(Project.id != current_project_id)
    if db.scalar(query):
        raise HTTPException(409, "项目名称已存在，请使用其他项目名称")
    return normalized_name


def _source_link(db: Session, external_project_id: str, project: Project, token, publisher_id: str | None = None, publisher_name: str | None = None) -> OpenApiProjectLink:
    """Create or complete the source label from the authenticated Token."""
    link = db.scalar(select(OpenApiProjectLink).where(OpenApiProjectLink.external_project_id == external_project_id))
    if link is None:
        link = OpenApiProjectLink(
            external_project_id=external_project_id,
            project_id=project.id,
            token_id=token.id,
            source_name=token.name,
        )
        db.add(link)
    elif not link.source_name:
        # Existing API projects predate source labels; preserve the first
        # known caller rather than altering their business project names.
        link.source_name = token.name
    if publisher_id and publisher_name and publisher_id.strip() and publisher_name.strip():
        link.publisher_id = publisher_id.strip()
        link.publisher_name = publisher_name.strip()
    return link


def _require_link_owner(db: Session, link: OpenApiProjectLink, token) -> None:
    """Keep one external Token isolated to its own projects.

    A legacy link without ``token_id`` may only be claimed by a Token which
    already owns a historical deployment task for that exact project.
    """
    if link.token_id == token.id:
        return
    if link.token_id:
        raise HTTPException(404, "项目不存在")
    known_job = db.scalar(select(OpenApiDeploymentJob.id).where(
        OpenApiDeploymentJob.project_id == link.project_id,
        OpenApiDeploymentJob.token_id == token.id,
    ))
    if not known_job:
        raise HTTPException(404, "项目不存在")
    link.token_id = token.id
    db.flush()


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
    project_name: str = Form(..., min_length=1, max_length=24),
    publisher_id: str | None = Form(default=None, max_length=160),
    publisher_name: str | None = Form(default=None, max_length=100),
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
    if link and project:
        _require_link_owner(db, link, token)
    project_name = _ensure_project_name_available(db, project_name, project.id if project else None)
    if not project:
        project = Project(
            name=project_name, slug=project_slug(external_project_id),
            source_type=SourceType.upload, owner_id=owner.id,
        )
        db.add(project)
        db.flush()
        _source_link(db, external_project_id, project, token, publisher_id, publisher_name)
        db.commit()
    else:
        project.name = project_name
        _source_link(db, external_project_id, project, token, publisher_id, publisher_name)
        db.commit()
    # Reuse the browser upload path so ZIP safety and source-version retention
    # are exactly the same for external callers and human users.
    archive.filename = "source.zip"
    # The browser route receives ``upload_id`` from FastAPI.  The open API
    # calls this service directly, so it must provide its own isolated batch.
    await upload_source(project.id, [archive], upload_id=f"open-{uuid.uuid4().hex}", db=db, user=owner)
    job = OpenApiDeploymentJob(token_id=token.id, project_id=project.id, node_id=node.id)
    db.add(job)
    audit(db, owner, "open_api_submit", "open_api_deployment", job.id, f"{external_project_id} -> {project.name}")
    db.commit()
    db.refresh(job)
    tasks.add_task(run_source_deployment, job.id, owner.id)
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
    if link and project:
        _require_link_owner(db, link, token)
    project_name = _ensure_project_name_available(db, body.project_name, project.id if project else None)
    if not project:
        project = Project(
            name=project_name, slug=project_slug(external_project_id),
            source_type=SourceType.upload, owner_id=owner.id,
        )
        db.add(project)
        db.flush()
        _source_link(db, external_project_id, project, token, body.publisher_id, body.publisher_name)
    else:
        project.name = project_name
        _source_link(db, external_project_id, project, token, body.publisher_id, body.publisher_name)
    save_image_source(project, image, body.container_port, body.environment)
    job = OpenApiDeploymentJob(token_id=token.id, project_id=project.id, node_id=node.id)
    db.add(job)
    audit(db, owner, "open_api_image_submit", "open_api_deployment", job.id, f"{external_project_id} -> {image}")
    db.commit()
    db.refresh(job)
    tasks.add_task(run_archive_deployment, job.id, owner.id)
    return _job_view(db, job, external_project_id)


@router.post("/api/open/v1/image-archives", response_model=OpenApiDeploymentOut)
async def submit_image_archive(
    tasks: BackgroundTasks,
    external_project_id: str = Form(..., min_length=1, max_length=160),
    project_name: str = Form(..., min_length=1, max_length=24),
    publisher_id: str | None = Form(default=None, max_length=160),
    publisher_name: str | None = Form(default=None, max_length=100),
    container_port: int = Form(..., ge=1, le=65535),
    archive: UploadFile = File(...),
    node_id: str | None = Form(default=None),
    db: Session = Depends(get_db),
    token=Depends(require_open_api_token),
):
    external_project_id = external_project_id.strip()
    owner = _owner(db, token)
    node = default_node(db, node_id)
    link, project = linked_project(db, external_project_id)
    if link and not project:
        db.delete(link)
        db.commit()
        link = None
    if link and project:
        _require_link_owner(db, link, token)
    project_name = _ensure_project_name_available(db, project_name, project.id if project else None)
    if not project:
        project = Project(name=project_name, slug=project_slug(external_project_id), source_type=SourceType.upload, owner_id=owner.id)
        db.add(project)
        db.flush()
        _source_link(db, external_project_id, project, token, publisher_id, publisher_name)
    else:
        project.name = project_name
        _source_link(db, external_project_id, project, token, publisher_id, publisher_name)
    archive_path, image = await _save_image_archive(project.id, archive)
    save_image_source(project, image, container_port, {}, archive_path)
    job = OpenApiDeploymentJob(token_id=token.id, project_id=project.id, node_id=node.id)
    db.add(job)
    audit(db, owner, "open_api_image_archive_submit", "open_api_deployment", job.id, f"{external_project_id} -> {image}")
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


@router.delete("/api/open/v1/projects/{external_project_id}")
def delete_open_project(external_project_id: str, db: Session = Depends(get_db), token=Depends(require_open_api_token)):
    """Fully remove a Token-owned external project and all platform resources."""
    link, project = linked_project(db, external_project_id.strip())
    if not link or not project:
        raise HTTPException(404, "项目不存在")
    _require_link_owner(db, link, token)
    owner = _owner(db, token)
    audit(db, owner, "open_api_delete", "open_api_project", external_project_id, "完整删除项目及平台资源")
    result = delete_project(project.id, remove_data=True, delete_volumes=None, keep_project=False, db=db, user=owner)
    return {"external_project_id": external_project_id, **result}
