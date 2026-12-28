"""Background orchestration for an archive submitted by a trusted caller."""

from __future__ import annotations

import hashlib
import json
import shlex
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import select

from ..database import SessionLocal
from ..deployment.release_routes import deploy_from_open_api
from ..deployment.image_cleanup import verify_registry_tag
from ..models import DeploymentSettings, Node, OpenApiDeploymentJob, OpenApiProjectLink, Project, User
from ..node_defaults import default_deployment_node
from ..project_data.integration_analysis import analyze_project_integrations_service
from ..schemas import DeployIn
from ..ssh import SSHNode
from .image_source import save_image_source


def project_slug(external_project_id: str) -> str:
    # The external identity can contain Chinese or spaces. Keep the platform
    # slug predictable and safe without asking the caller to invent another id.
    return "studio-" + hashlib.sha256(external_project_id.encode("utf-8")).hexdigest()[:16]


def default_node(db, requested_node_id: str | None) -> Node:
    if requested_node_id:
        node = db.get(Node, requested_node_id)
        if node and node.enabled:
            return node
        raise HTTPException(404, "目标发布服务器不可用")
    return default_deployment_node(db)


def run_archive_deployment(job_id: str, user_id: str) -> None:
    """Import an optional image archive, then enqueue its generated Compose.

    Image submissions are already-built artifacts, not source code.  They
    deliberately bypass AI/source analysis while retaining the normal release,
    port-allocation, health-check and rollback pipeline.
    """
    with SessionLocal() as db:
        job = db.get(OpenApiDeploymentJob, job_id)
        if not job:
            return
        project, user = db.get(Project, job.project_id), db.get(User, user_id)
        if not project or not user:
            job.status, job.stage, job.error = "failed", "初始化失败", "关联项目或发布用户不存在"
            db.commit()
            return
        try:
            image_metadata = _image_metadata(project)
            archive_path = str(image_metadata.get("archive_path") or "")
            job.status, job.stage = "uploading", "正在推送到平台镜像仓库"
            db.commit()
            registry_image = _publish_image_to_registry(
                db, project, db.get(Node, job.node_id), str(image_metadata.get("image") or ""), archive_path, job.id,
            )
            # Only the platform-registry reference belongs in the executable
            # Compose.  The caller's image name and the uploaded tar are input
            # artifacts, not a dependency of future restarts or rollbacks.
            save_image_source(project, registry_image, int(image_metadata.get("container_port") or project.container_port or 80), {})
            if archive_path:
                Path(archive_path).unlink(missing_ok=True)
            job.status, job.stage = "validating", "镜像已校验，正在准备发布"
            db.commit()
            job.status, job.stage = "queued", "正在加入发布队列"
            db.commit()
            deployment = deploy_from_open_api(
                project.id,
                DeployIn(node_id=job.node_id),
                db,
                user,
                publisher_label=(project.external_source_name or project.external_publisher_name),
            )
            job.deployment_id = deployment.id
            job.status, job.stage = "queued", "已进入发布队列"
            db.commit()
        except Exception as exc:
            db.rollback()
            job = db.get(OpenApiDeploymentJob, job_id)
            if job:
                detail = exc.detail if isinstance(exc, HTTPException) else str(exc)
                job.status, job.stage, job.error = "failed", "处理失败", str(detail)[:2000]
                db.commit()


def run_source_deployment(job_id: str, user_id: str) -> None:
    """Analyse an external source upload, then publish it to its default node."""
    with SessionLocal() as db:
        job = db.get(OpenApiDeploymentJob, job_id)
        if not job:
            return
        project, user = db.get(Project, job.project_id), db.get(User, user_id)
        if not project or not user:
            job.status, job.stage, job.error = "failed", "初始化失败", "关联项目或发布用户不存在"
            db.commit()
            return
        try:
            job.status, job.stage = "analyzing", "正在分析源码"
            db.commit()
            result = analyze_project_integrations_service(project.id, db, user)
            if result.get("phase") != "completed":
                raise RuntimeError(str(result.get("error") or "源码分析未完成"))
            job.status, job.stage = "queued", "分析完成，正在加入发布队列"
            db.commit()
            deployment = deploy_from_open_api(
                project.id,
                DeployIn(node_id=job.node_id),
                db,
                user,
                publisher_label=(project.external_source_name or project.external_publisher_name),
            )
            job.deployment_id = deployment.id
            job.status, job.stage = "queued", "已进入发布队列"
            db.commit()
        except Exception as exc:
            db.rollback()
            job = db.get(OpenApiDeploymentJob, job_id)
            if job:
                detail = exc.detail if isinstance(exc, HTTPException) else str(exc)
                job.status, job.stage, job.error = "failed", "处理失败", str(detail)[:2000]
                db.commit()


def _image_metadata(project: Project) -> dict:
    if not project.source_path:
        return {}
    path = Path(project.source_path) / ".yunzhou-image.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _publish_image_to_registry(
    db, project: Project, node: Node | None, source_image: str, archive_path: str, job_id: str,
) -> str:
    """Make every external image a platform-owned registry version.

    An archive is loaded only long enough to push it.  A reference submission
    is first pulled on the selected node.  Both paths end with one immutable
    ``yunzhou.hub`` reference, so deployments and rollbacks never depend on a
    caller's registry or an uploaded tar file.
    """
    source = Path(archive_path) if archive_path else None
    if not node or (source and not source.is_file()):
        raise RuntimeError("镜像包不存在或目标服务器不可用")
    if not source_image:
        raise RuntimeError("镜像包未包含可用镜像名称")
    policy = db.get(DeploymentSettings, "default")
    endpoint = ((policy.registry_endpoint if policy else "yunzhou.hub:5000") or "yunzhou.hub:5000").strip().rstrip("/")
    namespace = ((policy.registry_namespace if policy else "yunzhou") or "yunzhou").strip("/")
    repository = f"{namespace}/{project.slug}"
    tag = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S") + "-" + job_id[:8]
    registry_image = f"{endpoint}/{repository}:{tag}"
    remote = f"/tmp/yunzhou-image-{job_id}.tar"
    with SSHNode(node) as ssh:
        try:
            if source:
                ssh.upload_file(str(source), remote)
                prepare = f"docker load -i {shlex.quote(remote)}"
            else:
                prepare = f"docker pull {shlex.quote(source_image)}"
            command = (
                f"{prepare} && docker tag {shlex.quote(source_image)} {shlex.quote(registry_image)} && "
                f"docker push {shlex.quote(registry_image)}"
            )
            code, output = ssh.run(command, timeout=3600)
            if code:
                raise RuntimeError("镜像入库失败：" + output[-1600:])
            if not verify_registry_tag(repository, tag):
                raise RuntimeError("平台镜像仓库未确认收到镜像标签")
            return registry_image
        finally:
            ssh.run(f"rm -f {shlex.quote(remote)}", timeout=30)


def linked_project(db, external_project_id: str) -> tuple[OpenApiProjectLink | None, Project | None]:
    link = db.scalar(select(OpenApiProjectLink).where(OpenApiProjectLink.external_project_id == external_project_id))
    return link, (db.get(Project, link.project_id) if link else None)
