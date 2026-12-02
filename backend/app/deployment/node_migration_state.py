"""State transfer for a deliberate stop-the-world node migration.

Project data lives in project-namespaced Docker volumes.  A migration keeps
the old volumes untouched, stops the old application and managed data stack,
copies a consistent tar snapshot through the control plane, then lets the
ordinary target release start against the restored volumes.
"""

from __future__ import annotations

import re
import shlex
import tempfile
from pathlib import Path

from sqlalchemy import desc, select

from ..models import DeployStatus, Deployment, Node, Project
from ..ssh import SSHNode
from .data_services import stop_project_data_services
from .execution_log import log
from .release_runtime import start_deployment, stop_deployment


def _project_volumes(ssh: SSHNode, project: Project) -> list[str]:
    prefix = f"yunzhou-{project.slug}-"
    code, output = ssh.run(
        "docker volume ls --format '{{.Name}}' | grep -F " + shlex.quote(prefix) + " || true",
        timeout=30,
    )
    if code:
        raise RuntimeError("读取项目数据卷失败：" + output[-500:])
    return sorted({name.strip() for name in output.splitlines() if name.strip().startswith(prefix)})


def _source_release(db, deployment: Deployment) -> tuple[Deployment, Node] | None:
    source = db.scalar(select(Deployment).where(
        Deployment.project_id == deployment.project_id,
        Deployment.id != deployment.id,
        Deployment.status == DeployStatus.success,
    ).order_by(desc(Deployment.created_at)))
    if not source:
        return None
    node = db.get(Node, source.node_id)
    return (source, node) if node else None


def migrate_project_state(db, deployment: Deployment, project: Project, target: Node) -> list[str]:
    """Stop, copy and restore project-owned volumes for a node migration.

    This runs only after the candidate image/configuration has reached the
    target, minimizing the planned outage.  On a transfer failure the old
    service is started again and the source data is never removed.
    """
    if deployment.trigger != "node_migration":
        return []
    source_pair = _source_release(db, deployment)
    if not source_pair:
        raise RuntimeError("未找到可迁移的当前运行版本")
    source_deployment, source_node = source_pair
    if source_node.id == target.id:
        raise RuntimeError("迁移源与目标服务器相同")

    log(deployment.id, f"[节点迁移] 已完成目标节点准备，开始停机迁移：{source_node.name} → {target.name}。\n")
    stopped = False
    try:
        # Stop writers before taking the volume archive; this makes MySQL,
        # Redis and application upload/content volumes internally consistent.
        stop_deployment(source_deployment, project, source_node, release_ports=True)
        stop_project_data_services(project, source_node, db)
        stopped = True
        log(deployment.id, "[节点迁移] 原节点应用和平台托管数据服务已停止，开始同步数据卷。\n")

        with SSHNode(source_node) as source_ssh, SSHNode(target) as target_ssh, tempfile.TemporaryDirectory(prefix="yunzhou-node-migration-") as local_root:
            volumes = _project_volumes(source_ssh, project)
            if not volumes:
                log(deployment.id, "[节点迁移] 未发现项目本地数据卷，跳过数据复制。\n")
                return []
            copied: list[str] = []
            for index, volume in enumerate(volumes, start=1):
                safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "-", volume)
                source_archive = f"/tmp/yunzhou-migrate-{deployment.id[:8]}-{index}.tar.gz"
                local_archive = Path(local_root) / f"{safe_name}.tar.gz"
                target_archive = f"/tmp/yunzhou-migrate-{deployment.id[:8]}-{index}.tar.gz"
                log(deployment.id, f"[节点迁移] 正在同步数据卷 {index}/{len(volumes)}：{volume}。\n")
                pack = (
                    f"mount=$(docker volume inspect -f '{{{{.Mountpoint}}}}' {shlex.quote(volume)}) && "
                    f"tar -C \"$mount\" -czf {shlex.quote(source_archive)} ."
                )
                code, output = source_ssh.run(pack, timeout=3600)
                if code:
                    raise RuntimeError(f"打包数据卷 {volume} 失败：" + output[-800:])
                try:
                    source_ssh.download_file(source_archive, str(local_archive))
                    target_ssh.upload_file(str(local_archive), target_archive)
                    restore = (
                        f"if docker volume inspect {shlex.quote(volume)} >/dev/null 2>&1; then "
                        f"mount=$(docker volume inspect -f '{{{{.Mountpoint}}}}' {shlex.quote(volume)}); "
                        "test -z \"$(find \"$mount\" -mindepth 1 -print -quit)\" || exit 43; "
                        f"else docker volume create {shlex.quote(volume)} >/dev/null; "
                        f"mount=$(docker volume inspect -f '{{{{.Mountpoint}}}}' {shlex.quote(volume)}); fi; "
                        f"tar -C \"$mount\" -xzf {shlex.quote(target_archive)}; rm -f {shlex.quote(target_archive)}"
                    )
                    code, output = target_ssh.run(restore, timeout=3600)
                    if code:
                        if code == 43:
                            raise RuntimeError(f"目标节点已存在非空数据卷 {volume}；为防止覆盖数据已停止迁移")
                        raise RuntimeError(f"恢复数据卷 {volume} 失败：" + output[-800:])
                    copied.append(volume)
                finally:
                    source_ssh.run(f"rm -f {shlex.quote(source_archive)}", timeout=30)
                    local_archive.unlink(missing_ok=True)
            log(deployment.id, f"[节点迁移] 已同步 {len(copied)} 个项目数据卷，正在启动目标节点服务。\n")
            return copied
    except Exception:
        if stopped:
            try:
                start_deployment(source_deployment, project, source_node, db)
                log(deployment.id, "[节点迁移回退] 数据迁移未完成，原节点服务已恢复，原数据卷未修改。\n")
            except Exception as restore_error:
                log(deployment.id, f"[节点迁移回退失败] 原节点自动恢复失败：{restore_error}\n")
        raise


def restore_migration_source(db, deployment: Deployment, project: Project) -> None:
    """Bring the stopped source back when target startup/verification fails."""
    source_pair = _source_release(db, deployment)
    if not source_pair:
        raise RuntimeError("未找到可恢复的迁移源版本")
    source_deployment, source_node = source_pair
    start_deployment(source_deployment, project, source_node, db)
    log(deployment.id, "[节点迁移回退] 目标节点未通过后续启动或验证，原节点服务已恢复；原数据卷保持不变。\n")
