"""Retry a stopped or failed deployment without changing user source."""

from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..database import get_db
from ..models import DeployStatus, Deployment, Node, Project, Role, SourceType, User
from ..project_setup import normalized_uploaded_source_root
from ..node_management import require_reachable_node
from .external_preflight import validate_external_integrations_for_deploy
from .view_service import make_deployment_plan

router = APIRouter()


@router.post("/api/deployments/{item_id}/retry")
def retry_deployment(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    previous = db.get(Deployment, item_id)
    if not previous:
        raise HTTPException(404, "部署不存在")
    if previous.status not in (DeployStatus.stopped, DeployStatus.failed):
        raise HTTPException(409, "只有已停止或失败的部署可以继续")
    project, node = db.get(Project, previous.project_id), db.get(Node, previous.node_id)
    if not project or not node:
        raise HTTPException(404, "项目或节点不存在")
    if project.source_type == SourceType.upload and project.source_path:
        source_path = Path(project.source_path)
        if source_path.is_dir():
            normalized = normalized_uploaded_source_root(source_path)
            if normalized != source_path:
                project.source_path = str(normalized)
                audit(db, user, "normalize_uploaded_source_root", "project", project.id, f"{source_path} -> {normalized}")
    require_reachable_node(node, db)
    active = db.scalar(select(Deployment).where(Deployment.project_id == project.id, Deployment.node_id == node.id, Deployment.status.in_([DeployStatus.queued, DeployStatus.running])).order_by(Deployment.created_at.desc()))
    if active:
        raise HTTPException(409, f"该项目在此服务器已有进行中的部署任务（{active.id[:8]}），请等待完成或先停止该任务")
    validate_external_integrations_for_deploy(project, node)
    plan = make_deployment_plan(project, node, db, allocate_port=True)
    item = Deployment(project_id=project.id, node_id=node.id, requested_by=user.id, status=DeployStatus.queued, trigger="retry", host_port=plan["host_port"], log_text=_plan_log(plan) + f"[继续] 从任务 {previous.id[:8]} 重新安全执行\n")
    db.add(item); db.flush()
    audit(db, user, "retry_deployment", "deployment", item.id, f"from={previous.id}")
    db.commit(); db.refresh(item)
    return item


def _plan_log(plan: dict) -> str:
    port = plan["port_mode"] if plan["host_port"] is None else f"{plan['host_port']} → {plan['container_port'] or '待识别'}"
    lines = ["[计划] 发布前分析完成", f"目标服务器：{plan['node']}（{plan['node_address']}）", f"构建方式：{plan['build_mode']}", f"端口规划：{port}"]
    lines.extend(f"{index + 1}. {step['title']}：{step['detail']}" for index, step in enumerate(plan["steps"]))
    return "\n".join(lines) + "\n"
