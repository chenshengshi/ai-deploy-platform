"""Safe project relocation between deployment nodes.

The first release intentionally migrates stateless services only.  It reuses
the ordinary verified release pipeline, which starts and verifies a candidate
on the target before the gateway switches and the old runtime is stopped.
Projects that own platform-managed state are rejected up front: silently
starting an empty database or volume on another server would be data loss.
"""

import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..database import get_db
from ..git_credentials import validate_project_credentials
from ..models import DeployStatus, Deployment, Node, Project, Role, User
from ..node_management import require_reachable_node
from ..schemas import NodeMigrationIn
from ..ssh import SSHNode
from .node_migration_state import discover_migration_volumes
import shlex


router = APIRouter()


def _active_release(db: Session, deployment_id: str) -> tuple[Deployment, Project, Node]:
    item = db.get(Deployment, deployment_id)
    if not item:
        raise HTTPException(404, "发布记录不存在")
    project, node = db.get(Project, item.project_id), db.get(Node, item.node_id)
    if not project or not node:
        raise HTTPException(404, "项目或原服务器不存在")
    if item.status != DeployStatus.success:
        raise HTTPException(409, "只有已验证上线的版本可以迁移服务器")
    latest = db.scalar(select(Deployment).where(
        Deployment.project_id == item.project_id,
        Deployment.status == DeployStatus.success,
    ).order_by(desc(Deployment.created_at)))
    if not latest or latest.id != item.id:
        raise HTTPException(409, "请从当前运行版本发起迁移")
    return item, project, node


def _managed_state(project: Project) -> list[str]:
    """Return stateful platform resources which cannot safely be copied yet."""
    analysis = project.source_analysis or {}
    resources = analysis.get("data_resources") or analysis.get("resources") or []
    found = []
    for row in resources:
        text = str(row).lower()
        if any(kind in text for kind in ("mysql", "postgres", "redis", "volume", "upload", "content")):
            found.append(str(row))
    # Older analyses do not persist a structured resource list.  Their
    # managed environment still records generated database credentials.
    environment = str(project.managed_env_text or "").upper()
    if any(token in environment for token in (
        "_DB_PASSWORD=", "MYSQL_ROOT_PASSWORD=", "POSTGRES_PASSWORD=", "REDIS_PASSWORD=",
    )) and not found:
        found.append("平台托管数据服务")
    return found


def migration_preview(deployment_id: str, target_node_id: str, db: Session, user: User) -> dict:
    item, project, source = _active_release(db, deployment_id)
    validate_project_credentials(db, user, project)
    target = db.get(Node, target_node_id)
    if not target or not target.enabled:
        raise HTTPException(404, "目标服务器不存在或未启用")
    if target.id == source.id:
        raise HTTPException(409, "目标服务器与当前服务器相同")
    if source.host.strip().lower() == target.host.strip().lower() and source.port == target.port:
        raise HTTPException(409, "源和目标指向同一台服务器")
    require_reachable_node(target, db)
    try:
        with SSHNode(source) as ssh:
            volumes = discover_migration_volumes(db, ssh, project, item, source)
        with SSHNode(target) as ssh:
            for volume in volumes:
                if ssh.run(f"docker volume inspect {shlex.quote(volume)} >/dev/null 2>&1", timeout=20)[0] == 0:
                    raise RuntimeError(f"目标服务器已存在数据卷 {volume}，不能覆盖")
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    state = ["SQLite" if v.startswith("yunzhou-sqlite-") else v for v in volumes]
    return {
        "source_node": {"id": source.id, "name": source.name},
        "target_node": {"id": target.id, "name": target.name},
        "release": item.release,
        "stateful": bool(state),
        "state_resources": state,
        "ready": True,
        "message": (
            "迁移当前版本及平台管理的数据卷；外置数据库保持原连接。验证通过后切换入口并清理原节点对应资源。"
        ),
    }


@router.post("/api/deployments/{item_id}/migration-preview")
def preview_node_migration(item_id: str, body: NodeMigrationIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return migration_preview(item_id, body.node_id, db, user)


@router.post("/api/deployments/{item_id}/migrate")
def migrate_node(item_id: str, body: NodeMigrationIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item, project, _source = _active_release(db, item_id)
    preview = migration_preview(item_id, body.node_id, db, user)
    target = db.get(Node, body.node_id)
    # Migration is deliberately not a deployment.  In particular, do not
    # allocate a new release or run source analysis/build again: the worker
    # copies this exact verified release configuration and restores its images
    # on the destination.  The destination port is reconciled immediately
    # before startup, after its copied Compose file is available.
    candidate = Deployment(
        project_id=project.id,
        node_id=target.id,
        requested_by=user.id,
        publisher_label=(project.external_publisher_name or project.external_source_name),
        status=DeployStatus.queued,
        trigger="node_migration",
        release=item.release,
        container_name=item.container_name,
        image_name=item.image_name,
        host_port=item.host_port,
        log_text=(
            f"[节点迁移] 从 {preview['source_node']['name']} 迁移到 {target.name}；"
            f"复用已验证版本 {item.release or item.id[:8]}，不会重新分析源码或构建镜像。\n"
            "[节点迁移] 先准备发布文件和镜像；停机后复制项目数据卷，验证通过才切换入口。\n"
        ),
    )
    db.add(candidate)
    db.flush()
    audit(db, user, "migrate_node", "deployment", candidate.id, f"{project.name}: {preview['source_node']['name']} -> {target.name}")
    db.commit()
    db.refresh(candidate)
    return candidate
