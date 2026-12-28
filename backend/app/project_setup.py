"""Project creation, source upload, and basic configuration read APIs."""

from __future__ import annotations

import json
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from .archive_utils import safe_extract_zip
from .audit import audit
from .auth import current_user, require
from .config import decrypt, encrypt, settings
from .database import get_db
from .git_credentials import credential_for_user
from .models import Node, Project, ProjectAccess, Role, SourceType, User
from .project_storage import commit_source_version, discard_source_upload, start_source_upload
from .schemas import ProjectCreate, ProjectOut


router = APIRouter()


def require_upload_node(db: Session) -> None:
    """Do not accept source that cannot be analysed and published anywhere."""
    available = db.scalar(select(Node.id).where(Node.enabled == True).limit(1))
    if not available:
        raise HTTPException(409, "请先添加并启用发布服务器，再创建项目或上传源码")


def normalized_uploaded_source_root(path: Path) -> Path:
    """Unwrap repeated archive/folder wrappers without guessing inside a project."""
    markers = {
        "Dockerfile", "compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml",
        "package.json", "pom.xml", "pyproject.toml", "requirements.txt", "go.mod", "Cargo.toml",
    }
    current = path
    for _ in range(8):
        if any((current / name).is_file() for name in markers):
            break
        children = [item for item in current.iterdir() if not item.name.startswith(".")]
        if len(children) != 1 or not children[0].is_dir():
            break
        current = children[0]
    return current


def env_map(value: str | None) -> dict[str, str]:
    result = {}
    for line in (value or "").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, content = line.split("=", 1)
            result[key.strip()] = content.strip()
    return result


@router.get("/api/projects", response_model=list[ProjectOut])
def list_projects(db: Session = Depends(get_db), user: User = Depends(current_user)):
    query = select(Project)
    if user.role != Role.admin:
        query = query.where((Project.owner_id == user.id) | Project.id.in_(select(ProjectAccess.project_id).where(ProjectAccess.user_id == user.id)))
    projects = db.scalars(query.order_by(desc(Project.created_at))).all()
    # External callers historically sent the platform user's UUID as
    # publisher_name. Resolve it for display without changing the stored
    # source identity, so project cards show a person instead of an opaque ID.
    publisher_ids = {
        project.open_api_link.publisher_id
        for project in projects
        if project.open_api_link and project.open_api_link.publisher_id
    }
    publishers = {
        item.id: (item.display_name or item.username)
        for item in db.scalars(select(User).where(User.id.in_(publisher_ids))).all()
    } if publisher_ids else {}
    result = []
    for project in projects:
        row = ProjectOut.model_validate(project)
        link = project.open_api_link
        if link and link.publisher_id in publishers:
            row.external_publisher_name = publishers[link.publisher_id]
        result.append(row)
    return result


@router.post("/api/projects", response_model=ProjectOut)
def create_project(body: ProjectCreate, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    require_upload_node(db)
    normalized_name = body.name.strip()
    if not normalized_name:
        raise HTTPException(400, "项目名称不能为空")
    duplicate = db.scalar(
        select(Project.id).where(func.lower(Project.name) == normalized_name.casefold())
    )
    if duplicate:
        raise HTTPException(409, "项目名称已存在，请直接在原项目中更新源码或使用不同名称")
    if db.scalar(select(Project).where(Project.slug == body.slug)):
        raise HTTPException(409, "项目标识已存在")
    credential_for_user(db, user, body.git_credential_id)
    for repository in body.git_repositories:
        credential_for_user(db, user, repository.credential_id)
    data = body.model_dump(exclude={"env_text", "git_repositories"})
    data["name"] = normalized_name
    repositories = [row.model_dump() for row in body.git_repositories]
    item = Project(
        **data,
        git_repositories_json=json.dumps(repositories, ensure_ascii=False),
        env_text_encrypted=encrypt(body.env_text),
        owner_id=user.id,
    )
    db.add(item)
    db.flush()
    if item.source_type == SourceType.git:
        item.integration_analysis_json = json.dumps({
            "status": "queued", "phase": "queued", "progress": 5,
            "summary": "项目已保存，等待后台拉取源码。",
            "queued_at": datetime.now(timezone.utc).isoformat(),
        }, ensure_ascii=False)
    audit(db, user, "create_project", "project", item.id, item.name)
    db.commit()
    db.refresh(item)
    return item


@router.post("/api/projects/{item_id}/upload", response_model=ProjectOut)
async def upload_source(item_id: str, files: list[UploadFile] = File(...), append: bool = False, finalize: bool = True, upload_id: str = Query("default"), db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    project = db.get(Project, item_id)
    if not project:
        raise HTTPException(404, "项目不存在")
    require_upload_node(db)
    try:
        target = start_source_upload(project.id, upload_id, append)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    max_source_bytes = 2 * 1024 * 1024 * 1024
    total_bytes = sum(path.stat().st_size for path in target.rglob("*") if path.is_file()) if append else 0
    existing_files = sum(1 for path in target.rglob("*") if path.is_file()) if append else 0
    if existing_files + len(files) > 30_000:
        raise HTTPException(413, "源码文件数量超过 30000 个，请排除 node_modules、构建产物后重新上传")
    try:
        for upload in files:
            relative = PurePosixPath((upload.filename or "file").replace("\\", "/"))
            if relative.is_absolute() or ".." in relative.parts:
                raise HTTPException(400, "文件路径不安全")
            output = target.joinpath(*relative.parts)
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("wb") as handle:
                while chunk := await upload.read(1024 * 1024):
                    total_bytes += len(chunk)
                    if total_bytes > max_source_bytes:
                        output.unlink(missing_ok=True)
                        raise HTTPException(413, "源码上传内容超过 2 GB，请排除依赖目录和构建产物后重新上传")
                    handle.write(chunk)
        if not finalize:
            return project
        if len(files) == 1 and files[0].filename and files[0].filename.lower().endswith(".zip"):
            archive = next(target.glob("*.zip"))
            extract_dir = target / "source"
            extract_dir.mkdir()
            with zipfile.ZipFile(archive) as zf:
                members = zf.infolist()
                if len(members) > 30_000 or sum(member.file_size for member in members) > max_source_bytes:
                    raise HTTPException(413, "ZIP 解压后的源码超过 2 GB 或 30000 个文件")
                safe_extract_zip(zf, extract_dir)
            archive.unlink()
            target = extract_dir
        target = normalized_uploaded_source_root(target)
        relative_source = target.relative_to(start_source_upload(project.id, upload_id, True))
        version = commit_source_version(project.id, upload_id)
        project.source_path = str(version / relative_source)
    except (HTTPException, ValueError, zipfile.BadZipFile) as exc:
        discard_source_upload(project.id, upload_id)
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(400, "源码压缩包无法读取") from exc
    project.integration_analysis_json = json.dumps({
        "status": "queued", "phase": "queued", "progress": 5,
        "summary": "源码已上传，等待后台 AI 分析。",
        "queued_at": datetime.now(timezone.utc).isoformat(),
    }, ensure_ascii=False)
    # ``commit_source_version`` owns retention and has already removed old
    # revisions.  Read the accepted version's parent only for the audit
    # message; keeping a second, undefined ``versions`` path here caused an
    # otherwise successful upload to return HTTP 500.
    old_versions = [entry for entry in version.parent.iterdir() if entry.is_dir()]
    audit(db, user, "upload_source", "project", project.id, f"source updated; {len(files)} files; kept {min(len(old_versions), 3)} previous versions")
    db.commit()
    db.refresh(project)
    return project


@router.get("/api/projects/{item_id}", response_model=ProjectOut)
def get_project(item_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    row = ProjectOut.model_validate(item)
    if item.open_api_link and item.open_api_link.publisher_id:
        publisher = db.get(User, item.open_api_link.publisher_id)
        if publisher:
            row.external_publisher_name = publisher.display_name or publisher.username
    return row


@router.get("/api/projects/{item_id}/environment")
def get_project_environment(item_id: str, db: Session = Depends(get_db), _: User = Depends(require(Role.admin, Role.deployer))):
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    return {
        "env_text": decrypt(item.env_text_encrypted) or "",
        "managed_env_text": item.managed_env_text or "",
        "integration_modes": item.integration_policy,
        "integration_analysis": json.loads(item.integration_analysis_json) if item.integration_analysis_json else None,
    }
