"""Execution path for a verified project relocation.

This is intentionally separate from the source deployment orchestrator.  A
node migration moves an already verified release, its generated configuration
and its project-owned data.  Re-running repository staging, AI analysis or a
Docker build here would both lengthen downtime and turn a migration into a
different operation.
"""

from __future__ import annotations

import shlex
import tempfile
import traceback
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import desc, select

from ..database import SessionLocal
from ..models import DeployStatus, Deployment, Node, Project
from ..ssh import SSHNode
from .access_verification import verify_access
from .compose_runtime import compose_file_args, remote_compose_files
from .execution_control import DeploymentCancelled, ensure_active
from .execution_log import log, log_stage
from .gateway import configure_platform_gateway, restore_platform_gateway, snapshot_platform_gateway
from .gateway_services import runtime_service_gateway_routes
from .image_cleanup import cleanup_migrated_source_runtime, cleanup_old_project_images
from .image_restore import restore_release_images
from .migration_history import clear_pre_migration_history
from .naming import project_directory
from .node_migration_state import (
    _project_volumes,
    clear_stale_target_volumes,
    migrate_project_state,
    remove_migrated_source_volumes,
    restore_migration_source,
)
from .release_runtime import start_deployment
from .runtime_policy import release_directories


def _source_pair(db, candidate: Deployment) -> tuple[Deployment, Project, Node, Node]:
    project = db.get(Project, candidate.project_id)
    target = db.get(Node, candidate.node_id)
    source = db.scalar(select(Deployment).where(
        Deployment.project_id == candidate.project_id,
        Deployment.id != candidate.id,
        Deployment.status == DeployStatus.success,
    ).order_by(desc(Deployment.created_at)))
    source_node = db.get(Node, source.node_id) if source else None
    if not project or not target or not source or not source_node:
        raise RuntimeError("迁移源版本、项目或服务器不存在")
    if not source.release:
        raise RuntimeError("当前版本没有可迁移的发布目录")
    return source, project, source_node, target


def _copy_verified_release(candidate: Deployment, source: Deployment, project: Project, source_node: Node, target: Node) -> str:
    """Copy only the release runtime directory; source code is never staged."""
    release = source.release or ""
    source_dirs = release_directories(source_node.work_dir, project_directory(project), project.slug, release)
    target_dir = f"{target.work_dir.rstrip('/')}/{project_directory(project)}/{release}"
    with SSHNode(source_node) as source_ssh, SSHNode(target) as target_ssh, tempfile.TemporaryDirectory(prefix="yunzhou-migrate-release-") as scratch:
        source_dir = ""
        for option in source_dirs:
            if source_ssh.run(f"test -d {shlex.quote(option)}", timeout=20)[0] == 0:
                source_dir = option
                break
        if not source_dir:
            raise RuntimeError("原节点发布目录不存在，不能安全迁移；请重新发布后再试")
        archive = f"/tmp/yunzhou-release-migrate-{candidate.id[:8]}.tar.gz"
        local_archive = Path(scratch) / "release.tar.gz"
        target_archive = f"/tmp/yunzhou-release-migrate-{candidate.id[:8]}.tar.gz"
        code, output = source_ssh.run(
            f"tar -C {shlex.quote(source_dir)} -czf {shlex.quote(archive)} .",
            timeout=1800,
        )
        if code:
            raise RuntimeError("打包已验证发布文件失败：" + output[-800:])
        try:
            source_ssh.download_file(archive, str(local_archive))
            target_ssh.upload_file(str(local_archive), target_archive)
            # A stale stopped migration may have left this release directory.
            # It is safe to replace only after proving no same-release Compose
            # runtime exists on the target.
            code, output = target_ssh.run(
                f"mkdir -p {shlex.quote(target.work_dir.rstrip('/') + '/' + project_directory(project))}; "
                f"rm -rf -- {shlex.quote(target_dir)}; mkdir -p {shlex.quote(target_dir)}; "
                f"tar -xzf {shlex.quote(target_archive)} -C {shlex.quote(target_dir)}; "
                f"rm -f -- {shlex.quote(target_archive)}",
                timeout=1800,
            )
            if code:
                raise RuntimeError("写入目标节点发布文件失败：" + output[-800:])
        finally:
            source_ssh.run(f"rm -f -- {shlex.quote(archive)}", timeout=30)
    return target_dir


def _prepare_images(db, candidate: Deployment, project: Project, target: Node, release_dir: str) -> None:
    if candidate.image_name:
        with SSHNode(target) as ssh:
            restore_release_images(db, candidate, project, target, ssh, [candidate.image_name])
        return
    with SSHNode(target) as ssh:
        files = remote_compose_files(ssh, release_dir)
        if not files:
            raise RuntimeError("迁移发布文件中未找到应用 Compose 配置")
        code, output = ssh.run(
            f"cd {shlex.quote(release_dir)} && docker compose -p migration-preflight "
            f"{compose_file_args(files)} config --images",
            timeout=60,
        )
        if code:
            raise RuntimeError("读取迁移版本镜像清单失败：" + output[-800:])
        images = [line.strip() for line in output.splitlines() if line.strip()]
        restored = restore_release_images(db, candidate, project, target, ssh, images)
        log(candidate.id, f"[节点迁移] 已在目标节点核对 {len(images)} 个应用镜像" + (f"，恢复 {len(restored)} 个缺失镜像" if restored else "") + "。\n")


def execute_node_migration(deployment_id: str) -> None:
    """Move one verified project release without invoking source deployment."""
    gateway_snapshot = None
    state_transferred = False
    source_volumes: list[str] = []
    with SessionLocal() as db:
        candidate = db.get(Deployment, deployment_id)
        if not candidate:
            return
        candidate.status = DeployStatus.running
        candidate.started_at = datetime.now(timezone.utc)
        db.commit()
        source = project = source_node = target = None
        stage = "prepare"
        try:
            source, project, source_node, target = _source_pair(db, candidate)
            log_stage(candidate.id, "开始", "analyze")
            log(candidate.id, "[节点迁移] 正在复制已验证发布文件；跳过源码读取、分析和构建。\n")
            ensure_active(candidate.id)
            release_dir = _copy_verified_release(candidate, source, project, source_node, target)
            _prepare_images(db, candidate, project, target, release_dir)
            log_stage(candidate.id, "完成", "analyze")

            stage = "start"
            log_stage(candidate.id, "开始", "start")
            ensure_active(candidate.id)
            # The expected destination volume names are taken from the source
            # project itself.  This avoids guessing Docker's data-root and
            # keeps legacy compose prefixes intact.
            with SSHNode(source_node) as source_ssh:
                source_volumes = _project_volumes(source_ssh, project)
            cleared = clear_stale_target_volumes(db, candidate, project, target, source_volumes)
            if cleared:
                log(candidate.id, "[节点迁移准备] 已清理目标节点上一次未完成迁移遗留的数据卷：" + "、".join(cleared) + "。\n")
            migrate_project_state(db, candidate, project, target, source_volumes)
            state_transferred = True
            output = start_deployment(candidate, project, target, db)
            log(candidate.id, f"[节点迁移] 目标节点服务已启动：{output}\n")
            gateway_snapshot = snapshot_platform_gateway(db, project.id)
            access = configure_platform_gateway(
                db, candidate, target, int(candidate.host_port or 0), project.domain,
                route_groups=runtime_service_gateway_routes(db, project, candidate, target) or None,
            )
            log_stage(candidate.id, "完成", "start")

            stage = "verify"
            log_stage(candidate.id, "开始", "verify")
            access = verify_access(db, candidate.id, access)
            ensure_active(candidate.id)
            source.status = DeployStatus.stopped
            source.error = None
            source.finished_at = datetime.now(timezone.utc)
            source.log_text = ((source.log_text or "") +
                f"\n[节点迁移] 已迁移至“{target.name}”并通过访问验证；原节点“{source_node.name}”的应用已停止。\n")[-200_000:]
            candidate.status = DeployStatus.success
            candidate.access_url = access
            candidate.finished_at = datetime.now(timezone.utc)
            db.commit()
            log_stage(candidate.id, "完成", "verify")
            log(candidate.id, f"[节点迁移] 验证通过，入口已切换到“{target.name}”；原节点“{source_node.name}”的应用已停止。\n")
            try:
                report = cleanup_old_project_images(db, candidate, project, source_node)
                log(candidate.id, "[节点迁移清理] 原节点未使用的项目镜像已整理：" + report + "。\n")
                source_report = cleanup_migrated_source_runtime(source, project, source_node)
                log(candidate.id, "[节点迁移清理] 原节点发布目录与不再使用的当前镜像已清理：" + source_report + "。\n")
                removed_volumes = remove_migrated_source_volumes(project, source_node, source_volumes)
                log(candidate.id, "[节点迁移清理] 原节点数据副本已删除：" + ("、".join(removed_volumes) if removed_volumes else "无项目数据卷") + "。\n")
                removed_history = clear_pre_migration_history(db, project, candidate)
                db.commit()
                log(candidate.id, f"[节点迁移收口] 已清理迁移前 {removed_history} 条发布记录及其详细日志；当前仅保留新节点记录。\n")
                image_report = cleanup_old_project_images(db, candidate, project, source_node)
                log(candidate.id, "[节点迁移清理] 清除旧记录后再次核对旧节点镜像：" + image_report + "。\n")
            except Exception as cleanup_error:
                log(candidate.id, f"[节点迁移清理] 镜像整理将在后台重试：{cleanup_error}\n")
        except DeploymentCancelled:
            candidate = db.get(Deployment, deployment_id)
            candidate.status = DeployStatus.stopped
            candidate.finished_at = datetime.now(timezone.utc)
            db.commit()
            log(candidate.id, "[停止] 节点迁移已停止。\n")
            if state_transferred and project:
                restore_migration_source(db, candidate, project)
        except Exception as exc:
            db.rollback()
            candidate = db.get(Deployment, deployment_id)
            if gateway_snapshot is not None and project:
                try:
                    restore_platform_gateway(db, project.id, gateway_snapshot)
                except Exception:
                    pass
            if state_transferred and project:
                try:
                    restore_migration_source(db, candidate, project)
                except Exception as restore_error:
                    log(candidate.id, f"[节点迁移回退失败] {restore_error}\n")
            candidate.status = DeployStatus.failed
            candidate.error = str(exc)
            candidate.finished_at = datetime.now(timezone.utc)
            db.commit()
            log_stage(candidate.id, "失败", stage, str(exc)[:500])
            log(candidate.id, "[节点迁移诊断]\n" + traceback.format_exc()[-8000:] + f"\n[失败] {exc}\n")
