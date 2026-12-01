"""Verified release switching with failure-safe restoration."""

from collections.abc import Callable
from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import audit
from ..models import DeployStatus, Deployment, Node, Project, User
from ..runtime_cache import invalidate_runtime_cache
from ..schemas import ScaleProjectIn
from .lifecycle import is_verified_release
from .release_runtime import start_deployment, stop_deployment
from .access_verification import verify_access
from .scaling import scale_project_service_all


def rollback_deployment_action(
    item_id: str,
    db: Session,
    user: User,
    apply_gateway: Callable[[Deployment, Project, Node], str],
) -> dict:
    """Activate a verified historical release and preserve the current one on failure."""
    target = db.get(Deployment, item_id)
    if not target:
        raise HTTPException(404, "发布版本不存在")
    if target.status != DeployStatus.stopped or not target.release or not target.access_url or not is_verified_release(target):
        raise HTTPException(409, "只有曾经成功上线并通过访问验证的历史版本可以回滚；失败或构建中途停止的版本不能回滚")
    project, node = db.get(Project, target.project_id), db.get(Node, target.node_id)
    if not project or not node:
        raise HTTPException(404, "项目或部署服务器不存在")
    active_task = db.scalar(select(Deployment).where(
        Deployment.project_id == project.id, Deployment.node_id == node.id,
        Deployment.status.in_([DeployStatus.queued, DeployStatus.running]),
    ))
    if active_task:
        raise HTTPException(409, "当前有发布任务正在执行，请完成或停止后再回滚")
    current = db.scalar(select(Deployment).where(
        Deployment.project_id == project.id, Deployment.node_id == node.id,
        Deployment.id != target.id, Deployment.status == DeployStatus.success,
    ).order_by(Deployment.created_at.desc()))
    if not current:
        raise HTTPException(409, "当前没有可保护的线上版本；请使用“重新启用”而不是回滚")

    original_started_at, original_finished_at = target.started_at, target.finished_at
    target.status, target.started_at, target.finished_at, target.error = DeployStatus.running, datetime.now(timezone.utc), None, None
    target.log_text = ((target.log_text or "") + f"\n[回滚开始] 正在从版本 {current.release or current.id[:8]} 切换到 {target.release}，不重新构建镜像。\n")[-200_000:]
    db.commit()
    current_stop_started = False
    try:
        # Historical releases normally retain the same published application
        # port. Docker cannot bind that port twice, so a "start candidate then
        # stop current" rollback is impossible for those releases.  Stop the
        # current runtime first, release its port, then validate the target;
        # any failure below immediately starts the original release again.
        # This deliberately trades a short switch-over interruption for a
        # correct, recoverable rollback instead of a guaranteed port conflict.
        current_stop_started = True
        stop_output = stop_deployment(current, project, node, release_ports=True)
        current.status, current.error = DeployStatus.stopped, None
        db.commit()
        output = start_deployment(target, project, node, db)
        access = apply_gateway(target, project, node)
        verify_access(db, target.id, access)
        db.commit()
        output += f"；原线上版本已停止并释放端口：{stop_output}"
    except Exception as exc:
        recovery_errors: list[str] = []
        try:
            stop_deployment(target, project, node, release_ports=True)
        except Exception as cleanup_exc:
            recovery_errors.append(f"候选版本清理失败：{cleanup_exc}")
        try:
            if current_stop_started:
                # Ensure the target has released any remapped port before the
                # protected release reconciles its own historical port.
                target = db.get(Deployment, item_id)
                if target:
                    target.status = DeployStatus.stopped
                current = db.get(Deployment, current.id)
                if current:
                    current.status = DeployStatus.stopped
                db.commit()
                start_deployment(current, project, node, db)
                current = db.get(Deployment, current.id)
                current.status = DeployStatus.success
            restored_access = apply_gateway(current, project, node)
            verify_access(db, current.id, restored_access)
        except Exception as restore_exc:
            recovery_errors.append(f"原线上版本恢复失败：{restore_exc}")
        suffix = ("；" + "；".join(recovery_errors)) if recovery_errors else ""
        target = db.get(Deployment, item_id)
        target.status, target.error = DeployStatus.stopped, f"回滚失败：{exc}{suffix}"
        target.started_at, target.finished_at = original_started_at, original_finished_at
        target.log_text = ((target.log_text or "") + f"[回滚失败] {exc}\n" + ("[恢复失败] " + suffix + "\n" if suffix else "[自动恢复] 已恢复回滚前的线上版本。\n"))[-200_000:]
        db.commit()
        invalidate_runtime_cache()
        raise HTTPException(502, target.error) from exc

    current = db.get(Deployment, current.id)
    current.status, current.error = DeployStatus.stopped, None
    current.log_text = ((current.log_text or "") + f"\n[版本切换] 已回滚至版本 {target.release}。\n")[-200_000:]
    target = db.get(Deployment, target.id)
    target.status, target.error, target.access_url = DeployStatus.success, None, access
    target.started_at, target.finished_at = original_started_at, original_finished_at
    target.log_text = ((target.log_text or "") + f"[回滚完成] {output}；访问验证通过：{access}\n")[-200_000:]
    audit(db, user, "rollback_deployment", "deployment", target.id, f"from={current.release};to={target.release}")
    db.commit()
    try:
        scale_project_service_all(project.id, ScaleProjectIn(replicas=1), db, user)
    except Exception as scale_exc:
        target = db.get(Deployment, target.id)
        target.log_text = ((target.log_text or "") + f"[副本同步] 主版本回滚成功，附加副本将在下次状态刷新时重试：{scale_exc}\n")[-200_000:]
        db.commit()
    invalidate_runtime_cache()
    return {"ok": True, "verified": True, "release": target.release, "access_url": access}
