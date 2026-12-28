"""Project release creation and history API routes.

Keeping this boundary separate prevents ordinary project-form changes from
accidentally changing the deployment queue or release history behaviour.
"""

import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import current_user, require
from ..config import encrypt
from ..database import get_db
from ..git_credentials import validate_project_credentials
from ..models import (
    DeployStatus,
    Deployment,
    DeploymentPortReservation,
    Node,
    Project,
    ProjectAccess,
    Role,
    User,
)
from ..node_management import require_reachable_node
from ..schemas import DeployIn, DeploymentOut
from .external_preflight import validate_external_integrations_for_deploy
from .view_service import deployment_view, make_deployment_plan


router = APIRouter()


def _project_has_managed_state(project: Project) -> bool:
    """Whether changing nodes requires the project migration workflow."""
    analysis = project.source_analysis or {}
    if "sqlite" in json.dumps(analysis, ensure_ascii=False).lower():
        return True
    resources = analysis.get("data_resources") or analysis.get("resources") or []
    if any(any(word in str(row).lower() for word in ("mysql", "postgres", "redis", "mongo", "minio", "volume", "upload", "content")) for row in resources):
        return True
    environment = str(project.managed_env_text or "").upper()
    return any(marker in environment for marker in (
        "_DB_PASSWORD=", "MYSQL_ROOT_PASSWORD=", "POSTGRES_PASSWORD=", "REDIS_PASSWORD=",
    ))


def plan_log(plan: dict) -> str:
    port = plan["port_mode"] if plan["host_port"] is None else f"{plan['host_port']} → {plan['container_port'] or '待识别'}"
    lines = [
        "[计划] 发布前分析完成",
        f"目标服务器：{plan['node']}（{plan['node_address']}）",
        f"构建方式：{plan['build_mode']}",
        f"端口规划：{port}",
    ]
    lines.extend(f"{index + 1}. {step['title']}：{step['detail']}" for index, step in enumerate(plan["steps"]))
    return "\n".join(lines) + "\n"


@router.post("/api/projects/{item_id}/deploy", response_model=DeploymentOut)
def deploy(item_id: str, body: DeployIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return _deploy(item_id, body, db, user)


def deploy_from_open_api(item_id: str, body: DeployIn, db: Session, user: User, publisher_label: str) -> Deployment:
    """Queue a trusted-system release without impersonating its owner."""
    return _deploy(item_id, body, db, user, publisher_label=publisher_label)


def _deploy(
    item_id: str,
    body: DeployIn,
    db: Session,
    user: User,
    publisher_label: str = "",
    trigger: str = "manual",
    log_prefix: str = "",
) -> Deployment:
    project, node = db.get(Project, item_id), db.get(Node, body.node_id)
    if not project or not node:
        raise HTTPException(404, "项目或节点不存在")
    validate_project_credentials(db, user, project)
    submitted = body.model_dump(exclude_unset=True)
    if "env_text" in submitted:
        env_text = str(body.env_text or "")
        invalid = [line for line in env_text.splitlines() if line.strip() and not line.lstrip().startswith("#") and "=" not in line]
        if invalid:
            raise HTTPException(400, "环境变量格式应为 KEY=VALUE，每行一项")
        legacy_modes, kept_lines = {}, []
        for line in env_text.splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                key = key.strip()
                if key in {"YUNZHOU_MYSQL_MODE", "YUNZHOU_REDIS_MODE", "YUNZHOU_POSTGRES_MODE"}:
                    legacy_modes[key.removeprefix("YUNZHOU_").removesuffix("_MODE").lower()] = value.strip()
                    continue
            kept_lines.append(line)
        if legacy_modes:
            policy = dict(project.integration_policy)
            for service, mode in legacy_modes.items():
                policy[service] = "external" if mode.lower() == "external" else "managed"
            project.integration_policy_json = json.dumps(policy, ensure_ascii=False)
        cleaned_env = "\n".join(kept_lines).strip()
        project.env_text_encrypted = encrypt(cleaned_env + "\n" if cleaned_env else "")
    if "integration_modes" in submitted and body.integration_modes is not None:
        policy = dict(project.integration_policy)
        for service in ("mysql", "redis", "postgres"):
            if service in body.integration_modes:
                policy[service] = "external" if str(body.integration_modes[service]).lower() == "external" else "managed"
        project.integration_policy_json = json.dumps(policy, ensure_ascii=False)
    for field in (
        "name", "domain", "container_port", "host_port", "load_balance_enabled",
        "replica_count", "load_balance_strategy", "deployment_mode", "release_strategy",
    ):
        if field in submitted:
            setattr(project, field, getattr(body, field))
    source_state = project.source_analysis or {}
    source_phase = source_state.get("phase") or source_state.get("status") or "ready"
    if source_phase in {"queued", "pulling", "analyzing", "running"}:
        raise HTTPException(409, "源码仍在后台拉取和分析，请等待项目显示“分析完成”后再发布")
    if source_phase == "failed":
        raise HTTPException(409, "源码处理失败，请先在“源码管理”中查看原因并重新分析")
    require_reachable_node(node, db)
    # A normal release compiles source and may create a fresh managed data
    # stack.  It must never be used as an accidental cross-node migration for
    # a stateful project, because that can start an empty database on the
    # selected node.  The dedicated migration flow copies volumes and reuses
    # the verified release instead.
    current_elsewhere = db.scalar(select(Deployment).where(
        Deployment.project_id == project.id,
        Deployment.node_id != node.id,
        Deployment.status == DeployStatus.success,
    ).order_by(Deployment.created_at.desc()))
    if trigger != "node_migration" and current_elsewhere and (
        _project_has_managed_state(project) or "[SQLite数据]" in (current_elsewhere.log_text or "")
    ):
        source_node = db.get(Node, current_elsewhere.node_id)
        raise HTTPException(
            409,
            f"项目当前在“{source_node.name if source_node else '原服务器'}”运行并包含数据资源；"
            "不能直接发布到其他服务器，请在项目设置中使用“迁移项目”。",
        )
    active = db.scalar(select(Deployment).where(
        Deployment.project_id == project.id,
        Deployment.node_id == node.id,
        Deployment.status.in_([DeployStatus.queued, DeployStatus.running]),
    ).order_by(Deployment.created_at.desc()))
    if active:
        raise HTTPException(409, f"该项目在此服务器已有进行中的部署任务（{active.id[:8]}），请等待完成或先停止该任务")
    validate_external_integrations_for_deploy(project, node)
    plan = make_deployment_plan(project, node, db, allocate_port=True)
    # An external project keeps its source identity on every release.  The
    # platform user who clicked Publish is returned separately as the actor
    # ("系统管理员代发"), so a stale/manual publisher label must not hide the
    # workshop origin.
    source_label = (project.external_source_name or project.external_publisher_name or "").strip()
    item = Deployment(
        project_id=project.id, node_id=node.id, requested_by=user.id,
        publisher_label=(source_label or publisher_label.strip())[:100],
        status=DeployStatus.queued, trigger=trigger, host_port=plan["host_port"],
        log_text=(log_prefix + plan_log(plan)),
    )
    db.add(item)
    db.flush()
    audit(db, user, "deploy", "deployment", item.id, f"{project.name} -> {node.name}; current form configuration saved atomically")
    db.commit()
    db.refresh(item)
    return item


def _deployment_list_item(item: Deployment, projects: dict[str, Project], nodes: dict[str, Node], requesters: dict[str, User] | None = None) -> dict:
    """Small, log-free payload for the project-card list.

    ``deployment_view`` intentionally does fairly deep log parsing for the
    release detail page.  Doing that work for every historical deployment on
    the project overview makes opening the page increasingly slow as records
    accumulate.  The cards only need these persisted fields; the full view is
    still fetched as soon as a user opens a release.
    """
    project, node = projects.get(item.project_id), nodes.get(item.node_id)
    requester = (requesters or {}).get(item.requested_by)
    node_address = (node.public_address or node.host) if node else ""
    publisher_label = (
        (project.external_source_name or project.external_publisher_name).strip()
        if project and (project.external_source_name or project.external_publisher_name)
        else item.publisher_label
    )
    return {
        "id": item.id,
        "project_id": item.project_id,
        "node_id": item.node_id,
        "requested_by": item.requested_by,
        "requested_by_username": requester.username if requester else None,
        "requested_by_display_name": (requester.display_name or requester.username) if requester else None,
        "publisher_label": publisher_label,
        "status": item.status,
        "trigger": item.trigger,
        "release": item.release,
        "container_name": item.container_name,
        "image_name": item.image_name,
        "host_port": item.host_port,
        "access_url": item.access_url,
        "log_text": "",
        "error": item.error,
        "created_at": item.created_at,
        "started_at": item.started_at,
        "finished_at": item.finished_at,
        # Progress is derived from the detailed log.  Keep it absent here
        # rather than pretending every running release is at 0%.
        "progress": None,
        "project_name": project.name if project else "未知项目",
        "project_slug": project.slug if project else "",
        "project_domain": project.domain if project else None,
        "node_name": node.name if node else "未知节点",
        "node_address": node.host if node else "",
        "node_access_url": f"http://{node_address}:{item.host_port}" if node_address and item.host_port else None,
        "platform_access_url": item.access_url,
        "service_ports": [],
    }


@router.get("/api/deployments")
def list_deployments(
    project_id: str | None = None,
    summary: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    access_condition = None
    query = select(Deployment).order_by(desc(Deployment.created_at))
    if user.role != Role.admin:
        access_condition = Deployment.project_id.in_(select(Project.id).where(
            (Project.owner_id == user.id) | Project.id.in_(select(ProjectAccess.project_id).where(ProjectAccess.user_id == user.id))
        ))
        query = query.where(access_condition)
    if project_id:
        query = query.where(Deployment.project_id == project_id)
    deployments = db.scalars(query.limit(100)).all()
    if not project_id:
        def ranked_ids(status: DeployStatus | None = None):
            ranked_query = select(
                Deployment.id.label("deployment_id"),
                func.row_number().over(partition_by=Deployment.project_id, order_by=Deployment.created_at.desc()).label("row_number"),
            )
            if access_condition is not None:
                ranked_query = ranked_query.where(access_condition)
            if status is not None:
                ranked_query = ranked_query.where(Deployment.status == status)
            ranked = ranked_query.subquery()
            return select(ranked.c.deployment_id).where(ranked.c.row_number == 1)

        summary_ids = ranked_ids().union(ranked_ids(DeployStatus.success))
        summary_rows = db.scalars(select(Deployment).where(Deployment.id.in_(summary_ids)).order_by(desc(Deployment.created_at))).all()
        known_ids = {item.id for item in deployments}
        deployments.extend(item for item in summary_rows if item.id not in known_ids)
        deployments.sort(key=lambda item: item.created_at, reverse=True)
    if summary:
        project_ids = {item.project_id for item in deployments}
        node_ids = {item.node_id for item in deployments}
        projects = {project.id: project for project in db.scalars(select(Project).where(Project.id.in_(project_ids))).all()} if project_ids else {}
        nodes = {node.id: node for node in db.scalars(select(Node).where(Node.id.in_(node_ids))).all()} if node_ids else {}
        requester_ids = {item.requested_by for item in deployments}
        requesters = {item.id: item for item in db.scalars(select(User).where(User.id.in_(requester_ids))).all()} if requester_ids else {}
        return [_deployment_list_item(item, projects, nodes, requesters) for item in deployments]

    ids = [item.id for item in deployments]
    requester_ids = {item.requested_by for item in deployments}
    requesters = {item.id: item for item in db.scalars(select(User).where(User.id.in_(requester_ids))).all()} if requester_ids else {}
    reservations: dict[str, list[DeploymentPortReservation]] = {}
    if ids:
        for row in db.scalars(select(DeploymentPortReservation).where(
            DeploymentPortReservation.deployment_id.in_(ids),
            DeploymentPortReservation.status.in_(["reserved", "active"]),
        ).order_by(DeploymentPortReservation.created_at)).all():
            reservations.setdefault(row.deployment_id, []).append(row)
    return [deployment_view(
        item, db, include_log=bool(project_id and item.status in (DeployStatus.queued, DeployStatus.running)),
        port_reservations=reservations.get(item.id, []), requester_by_id=requesters,
    ) for item in deployments]
