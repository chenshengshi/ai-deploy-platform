"""Dashboard and administrator-only account management routes."""

import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from .audit import audit
from .auth import current_user, hash_password, require
from .auth_routes import validate_password
from .database import get_db
from .git_credentials import credential_for_user
from .models import DeployStatus, Deployment, GitCredential, Node, PasswordHistory, Project, ProjectAccess, Role, User
from .schemas import UserCreate, UserOut, UserProjectsUpdate, UserUpdate
from .system_settings.security import get_security_config
from .deployment.view_service import deployment_view


router = APIRouter()


@router.get("/api/dashboard")
def dashboard(db: Session = Depends(get_db), user: User = Depends(current_user)):
    deployment_query = select(Deployment)
    project_query = select(Project)
    if user.role != Role.admin:
        accessible_project_ids = select(Project.id).where(
            (Project.owner_id == user.id) | Project.id.in_(select(ProjectAccess.project_id).where(ProjectAccess.user_id == user.id))
        )
        deployment_query = deployment_query.where(Deployment.project_id.in_(accessible_project_ids))
        project_query = project_query.where(Project.id.in_(accessible_project_ids))
    recent = db.scalars(deployment_query.order_by(desc(Deployment.created_at)).limit(8)).all()
    return {
        "projects": db.scalar(select(func.count()).select_from(project_query.subquery())) or 0,
        "nodes": db.query(Node).count(),
        "running": db.scalar(select(func.count()).select_from(deployment_query.where(Deployment.status.in_([DeployStatus.queued, DeployStatus.running])).subquery())) or 0,
        "success": db.scalar(select(func.count()).select_from(deployment_query.where(Deployment.status == DeployStatus.success).subquery())) or 0,
        "recent": [deployment_view(item, db, include_log=False) for item in recent],
    }


@router.get("/api/users", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), _: User = Depends(require(Role.admin))):
    users = db.scalars(select(User).order_by(User.created_at)).all()
    policy = get_security_config(db)
    online_window = timedelta(minutes=max(1, min(5, int(policy.session_timeout_minutes or 5))))
    now = datetime.now(timezone.utc)
    projects = db.scalars(select(Project).order_by(Project.name, Project.created_at)).all()
    owned: dict[str, list[Project]] = {}
    for project in projects:
        owned.setdefault(project.owner_id, []).append(project)
    shared: dict[str, list[Project]] = {}
    project_by_id = {project.id: project for project in projects}
    for access in db.scalars(select(ProjectAccess)).all():
        if access.project_id in project_by_id:
            shared.setdefault(access.user_id, []).append(project_by_id[access.project_id])
    result = []
    for item in users:
        active_at = item.last_active_at
        if active_at and not active_at.tzinfo:
            active_at = active_at.replace(tzinfo=timezone.utc)
        online = bool(item.active and active_at and now - active_at <= online_window)
        visible = projects if item.role == Role.admin else list({project.id: project for project in [*owned.get(item.id, []), *shared.get(item.id, [])]}.values())
        permission = "管理全部" if item.role == Role.admin else ("只读" if item.role == Role.viewer else "管理")
        result.append({
            "id": item.id, "username": item.username, "display_name": item.display_name, "role": item.role,
            "active": item.active, "failed_login_attempts": item.failed_login_attempts, "locked_until": item.locked_until,
            "last_login_at": item.last_login_at, "last_login_ip": item.last_login_ip, "last_active_at": item.last_active_at,
            "online": online, "created_at": item.created_at,
            "project_count": len(visible), "project_scope": "all" if item.role == Role.admin else "owned",
            "projects": [{"id": project.id, "name": project.name, "slug": project.slug, "permission": permission} for project in visible],
        })
    return result


@router.put("/api/users/{item_id}/projects")
def update_user_projects(item_id: str, body: UserProjectsUpdate, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    item = db.get(User, item_id)
    if not item:
        raise HTTPException(404, "用户不存在")
    if item.role == Role.admin:
        raise HTTPException(400, "管理员默认拥有全部项目，无需单独分配")
    project_ids = list(dict.fromkeys(body.project_ids))
    existing_ids = set(db.scalars(select(Project.id).where(Project.id.in_(project_ids))).all()) if project_ids else set()
    if len(existing_ids) != len(project_ids):
        raise HTTPException(400, "包含不存在的项目")
    owned_ids = set(db.scalars(select(Project.id).where(Project.owner_id == item.id)).all())
    for access in db.scalars(select(ProjectAccess).where(ProjectAccess.user_id == item.id)).all():
        db.delete(access)
    db.flush()
    for project_id in existing_ids - owned_ids:
        db.add(ProjectAccess(project_id=project_id, user_id=item.id))
    audit(db, user, "update_user_projects", "user", item.id, f"分配 {len(existing_ids)} 个项目")
    db.commit()
    return {"ok": True, "project_ids": project_ids}


@router.post("/api/users", response_model=UserOut)
def create_user(body: UserCreate, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    if db.scalar(select(User).where(User.username == body.username)):
        raise HTTPException(409, "用户名已存在")
    validate_password(body.password, get_security_config(db), db)
    item = User(username=body.username, display_name=body.display_name, password_hash=hash_password(body.password), role=body.role, password_changed_at=datetime.now(timezone.utc))
    db.add(item)
    db.flush()
    audit(db, user, "create_user", "user", item.id, item.username)
    db.commit()
    db.refresh(item)
    return item


@router.patch("/api/users/{item_id}", response_model=UserOut)
def update_user(item_id: str, body: UserUpdate, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    item = db.get(User, item_id)
    if not item:
        raise HTTPException(404, "用户不存在")
    changes = body.model_dump(exclude_unset=True)
    if item.id == user.id:
        if changes.get("active") is False:
            raise HTTPException(400, "不能停用当前登录账号")
        if changes.get("role") not in (None, Role.admin):
            raise HTTPException(400, "不能修改当前管理员的角色")
        if changes.get("password"):
            raise HTTPException(400, "请从右上角使用“修改密码”，修改后需重新登录")
    if changes.get("username") and changes["username"] != item.username and db.scalar(select(User).where(User.username == changes["username"])):
        raise HTTPException(409, "用户名已存在")
    for key, value in changes.items():
        if key == "password":
            validate_password(value, get_security_config(db), db, item)
            db.add(PasswordHistory(user_id=item.id, password_hash=item.password_hash))
            item.password_hash = hash_password(value)
            item.password_changed_at = datetime.now(timezone.utc)
        else:
            setattr(item, key, value)
    audit(db, user, "update_user", "user", item.id)
    db.commit()
    db.refresh(item)
    return item


@router.delete("/api/users/{item_id}")
def delete_user(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    item = db.get(User, item_id)
    if not item:
        raise HTTPException(404, "用户不存在")
    if item.id == user.id:
        raise HTTPException(400, "不能删除当前登录账号")
    if item.role == Role.admin:
        raise HTTPException(400, "管理员账号不能直接删除，请先调整角色")
    username, transferred, credential_count = item.username, 0, 0
    for project in db.scalars(select(Project).where(Project.owner_id == item.id)).all():
        project.owner_id = user.id
        transferred += 1
    for deployment in db.scalars(select(Deployment).where(Deployment.requested_by == item.id)).all():
        deployment.requested_by = user.id
    for credential in db.scalars(select(GitCredential).where(GitCredential.owner_id == item.id)).all():
        for project in db.scalars(select(Project).where(Project.git_credential_id == credential.id)).all():
            project.git_credential_id = None
        for project in db.scalars(select(Project).where(Project.git_repositories_json.contains(credential.id))).all():
            try:
                repositories = json.loads(project.git_repositories_json or "[]")
                for repository in repositories:
                    if repository.get("credential_id") == credential.id:
                        repository["credential_id"] = None
                project.git_repositories_json = json.dumps(repositories, ensure_ascii=False)
            except (TypeError, ValueError):
                pass
        db.delete(credential)
        credential_count += 1
    audit(db, user, "delete_user", "user", item.id, f"删除账号 {username}，移交 {transferred} 个项目，删除 {credential_count} 个 Git 凭据")
    db.delete(item)
    db.commit()
    return {"ok": True, "transferred_projects": transferred}


@router.post("/api/users/{item_id}/unlock", response_model=UserOut)
def unlock_user(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    item = db.get(User, item_id)
    if not item:
        raise HTTPException(404, "用户不存在")
    item.failed_login_attempts = 0
    item.locked_until = None
    audit(db, user, "unlock_user", "user", item.id, item.username)
    db.commit()
    db.refresh(item)
    return item
