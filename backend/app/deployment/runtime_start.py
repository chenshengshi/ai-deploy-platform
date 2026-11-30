"""Restart a stopped release while preserving its original release metadata."""

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import audit
from ..models import DeployStatus, Deployment, Node, Project, User
from ..runtime_cache import invalidate_runtime_cache
from .data_services import stop_project_data_services
from .release_runtime import start_deployment, stop_deployment
from .runtime_snapshot import runtime_snapshot
from .scaling import scale_project_service_all
from ..runtime_topology import _runtime_entry_is_data, _runtime_entry_is_running
from ..schemas import ScaleProjectIn


def start_stopped_deployment_action(item_id: str, db: Session, user: User) -> dict:
    item = db.get(Deployment, item_id)
    if not item:
        raise HTTPException(404, "部署不存在")
    if item.status != DeployStatus.stopped:
        raise HTTPException(409, "只有已停止的服务可以重新启用")
    active_release = db.scalar(select(Deployment).where(
        Deployment.project_id == item.project_id, Deployment.node_id == item.node_id,
        Deployment.id != item.id, Deployment.status == DeployStatus.success,
    ).order_by(Deployment.created_at.desc()))
    if active_release:
        raise HTTPException(409, "该服务器已有运行版本；如需切换历史版本，请使用“回滚到此版本”")
    data_was_running = True
    try:
        before = runtime_snapshot(item, db, force=True)
        data_was_running = any(_runtime_entry_is_data(row) and _runtime_entry_is_running(row) for row in before.get("containers", []))
    except Exception:
        pass
    original_started_at, original_finished_at = item.started_at, item.finished_at
    item.log_text = (item.log_text or "") + "\n[启用] 正在重新启动原发布版本...\n"
    db.commit()
    project, node = db.get(Project, item.project_id), db.get(Node, item.node_id)
    try:
        output = start_deployment(item, project, node, db)
        item = db.get(Deployment, item_id)
        item.status, item.error = DeployStatus.success, None
        item.started_at, item.finished_at = original_started_at, original_finished_at
        db.commit()
        scaled = scale_project_service_all(item.project_id, ScaleProjectIn(replicas=1), db, user)
        output += f"；项目 Service 已恢复，应用实例就绪 {scaled['ready']}/{scaled['desired']}"
    except Exception as exc:
        item = db.get(Deployment, item_id)
        cleanup_error = ""
        try:
            stop_deployment(item, project, node)
            if not data_was_running:
                stop_project_data_services(project, node, db)
        except Exception as cleanup_exc:
            cleanup_error = f"；自动清理失败：{cleanup_exc}"
        item = db.get(Deployment, item_id)
        item.status = DeployStatus.stopped
        item.error = f"启用失败：{exc}{cleanup_error}"
        if "原发布目录不存在" in str(exc):
            item.access_url = None
        item.started_at, item.finished_at = original_started_at, original_finished_at
        item.log_text = ((item.log_text or "") + f"[启用失败] {exc}\n" + (f"[清理异常] {cleanup_error}\n" if cleanup_error else "[自动清理] 未完成启动的容器已清理。\n"))[-200_000:]
        db.commit()
        raise HTTPException(502, item.error) from exc
    item = db.get(Deployment, item_id)
    item.log_text = ((item.log_text or "") + f"[启用确认] {output}\n")[-200_000:]
    audit(db, user, "start", "deployment", item.id)
    db.commit()
    invalidate_runtime_cache()
    return {"ok": True, "verified": True, "output": output}
