"""Safe stop operations for release and project runtime control."""

import re
import shlex
from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import audit
from ..deployer import platform_gateway_node, start_deployment, stop_deployment, stop_project_data_services
from ..models import DeployStatus, Deployment, DeploymentSettings, Node, Project, ProjectReplica, User
from ..runtime_cache import invalidate_runtime_cache
from ..runtime_scaling import _service_instance_prefix
from ..ssh import SSHNode


def stop_deployment_action(item_id: str, db: Session, user: User) -> dict:
    item = db.get(Deployment, item_id)
    if not item:
        raise HTTPException(404, "部署不存在")
    previous, original_finished_at = item.status, item.finished_at
    item.log_text = (item.log_text or "") + "\n[停止] 已收到请求，正在终止部署进程和容器...\n"
    item.status = DeployStatus.stopped
    item.finished_at = original_finished_at if previous == DeployStatus.success else datetime.now(timezone.utc)
    audit(db, user, "stop", "deployment", item.id)
    db.commit()
    try:
        protected_runtime = None
        if previous in (DeployStatus.queued, DeployStatus.running):
            protected_runtime = db.scalar(select(Deployment).where(
                Deployment.project_id == item.project_id, Deployment.node_id == item.node_id,
                Deployment.id != item.id, Deployment.status == DeployStatus.success,
            ).order_by(Deployment.created_at.desc()))
        builder_node = platform_gateway_node(db)
        if builder_node:
            with SSHNode(builder_node) as builder_ssh:
                builder_ssh.run("ids=$(docker ps -aq --filter label=yunzhou.deployment=" + shlex.quote(item.id) + "); [ -z \"$ids\" ] || docker rm -f $ids >/dev/null", timeout=30)
        removed_replica_names: set[str] = set()
        if not protected_runtime:
            node = db.get(Node, item.node_id)
            replicas = db.scalars(select(ProjectReplica).where(ProjectReplica.project_id == item.project_id, ProjectReplica.deployment_id == item.id)).all()
            removed_replica_names = {replica.container_name for replica in replicas}
            if node:
                with SSHNode(node) as ssh:
                    runtime_policy = db.get(DeploymentSettings, "default")
                    runtime_namespace = (runtime_policy.registry_namespace if runtime_policy else "yunzhou") or "yunzhou"
                    slug = db.get(Project, item.project_id).slug
                    modern_replica = "^" + re.escape(_service_instance_prefix(slug, "SERVICE", item.release, runtime_namespace).replace("-service", "-")) + ".+-([2-9]|[1-9][0-9]+)$"
                    _, discovered = ssh.run("docker ps -a --format '{{.Names}}' | grep -E " + shlex.quote("(^yz-" + re.escape(slug) + "-replica-[0-9]+$)|(" + modern_replica + ")") + " || true")
                    removed_replica_names.update(name.strip() for name in discovered.splitlines() if name.strip())
                    for name in removed_replica_names:
                        ssh.run(f"docker rm -f {shlex.quote(name)} >/dev/null 2>&1 || true")
                    for replica in replicas:
                        db.delete(replica)
            db.flush()
        output = stop_deployment(item, db.get(Project, item.project_id), db.get(Node, item.node_id), preserve_runtime=bool(protected_runtime))
        # A user may cancel a node migration after the old node has already
        # been deliberately stopped to obtain a consistent volume snapshot.
        # Cancellation must restore that source before reporting success;
        # otherwise a harmless click on “停止” leaves the original project
        # offline.  The log marker is written immediately after the source
        # stop, so an early build-stage cancellation does not touch it.
        if (
            item.trigger == "node_migration"
            and previous in (DeployStatus.queued, DeployStatus.running)
            and "[节点迁移] 原节点应用和平台托管数据服务已停止" in (item.log_text or "")
        ):
            from .node_migration_state import restore_migration_source
            restore_migration_source(db, item, db.get(Project, item.project_id))
            output += "；已恢复原节点服务"
        if protected_runtime:
            restored = start_deployment(protected_runtime, db.get(Project, protected_runtime.project_id), db.get(Node, protected_runtime.node_id), db)
            output += "；已核验并恢复原线上版本（" + restored + "）"
        else:
            output += f"；已停止并清理 {len(removed_replica_names)} 个应用副本，固定 Service 配置已保留"
    except Exception as exc:
        item = db.get(Deployment, item_id)
        item.status, item.finished_at = previous, original_finished_at
        item.log_text = (item.log_text or "") + f"[停止失败] {exc}\n"
        item.error = f"停止失败：{exc}"
        db.commit()
        raise HTTPException(502, item.error)
    item = db.get(Deployment, item_id)
    item.status = DeployStatus.stopped
    item.finished_at = original_finished_at if previous == DeployStatus.success else datetime.now(timezone.utc)
    item.error = None
    item.log_text = (item.log_text or "") + f"[停止确认] {output}\n"
    db.commit()
    invalidate_runtime_cache(item.id)
    return {"ok": True, "verified": True, "output": output}


def stop_project_runtime_action(item_id: str, db: Session, user: User) -> dict:
    project = db.get(Project, item_id)
    if not project:
        raise HTTPException(404, "项目不存在")
    active = db.scalars(select(Deployment).where(Deployment.project_id == item_id, Deployment.status == DeployStatus.success).order_by(Deployment.created_at.desc())).all()
    latest_stopped = None if active else db.scalar(select(Deployment).where(
        Deployment.project_id == item_id, Deployment.status == DeployStatus.stopped,
        Deployment.release.is_not(None), Deployment.access_url.is_not(None),
    ).order_by(Deployment.created_at.desc()))
    if not active and not latest_stopped:
        raise HTTPException(409, "项目当前没有可停止的运行环境")
    outputs: list[str] = []
    nodes: dict[str, Node] = {}
    for deployment in active or [latest_stopped]:
        node = db.get(Node, deployment.node_id)
        if not node:
            raise HTTPException(404, "部署服务器不存在")
        nodes[node.id] = node
        if deployment.status == DeployStatus.success:
            result = stop_deployment_action(deployment.id, db, user)
            outputs.append(str(result.get("output") or "应用服务已停止"))
    for node in nodes.values():
        outputs.append(stop_project_data_services(project, node, db))
    invalidate_runtime_cache()
    audit(db, user, "stop_project_runtime", "project", project.id, "应用与数据服务已全部停止")
    db.commit()
    return {"ok": True, "verified": True, "output": "；".join(filter(None, outputs))}
