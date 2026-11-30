"""Read-only release inspection and safe container-restart routes."""

import re
import shlex

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import current_user, require
from ..database import get_db
from ..deployer import platform_gateway_node
from ..models import DeployStatus, Deployment, Node, Project, ProjectDomainConfig, Role, User
from ..runtime_cache import invalidate_runtime_cache
from ..ssh import SSHNode
from .launch_config import deployment_launch_config_service
from .log_rendering import compact_docker_pull_log
from .logs import deployment_log_path
from .runtime_snapshot import runtime_snapshot
from .view_service import deployment_view


router = APIRouter()


@router.get("/api/deployments/{item_id}")
def get_deployment(item_id: str, stage: str | None = None, db: Session = Depends(get_db), _: User = Depends(current_user)):
    item = db.get(Deployment, item_id)
    if not item:
        raise HTTPException(404, "部署不存在")
    return deployment_view(item, db, stage=stage)


@router.get("/api/deployments/{item_id}/logs/download")
def download_deployment_log(item_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    item = db.get(Deployment, item_id)
    if not item:
        raise HTTPException(404, "部署不存在")
    project = db.get(Project, item.project_id)
    filename = f"{project.slug if project else 'deployment'}-{item.release or item.id[:8]}.log"
    path = deployment_log_path(item.id)
    content = compact_docker_pull_log(path.read_text(encoding="utf-8", errors="replace")) if path.is_file() else (item.log_text or "当前记录没有日志。")
    return Response(content=content, media_type="text/plain; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/api/deployments/{item_id}/gateway-config")
def deployment_gateway_config(item_id: str, db: Session = Depends(get_db), _: User = Depends(require(Role.admin, Role.deployer))):
    item = db.get(Deployment, item_id)
    if not item:
        raise HTTPException(404, "部署不存在")
    target, project = db.get(Node, item.node_id), db.get(Project, item.project_id)
    domain_config, gateway = db.get(ProjectDomainConfig, item.project_id), platform_gateway_node(db)
    if not target or not gateway or not item.host_port:
        raise HTTPException(404, "该部署尚未生成平台网关配置")
    filename = f"/data/yunzhou-control/data/gateway/conf.d/project-{item.project_id}.conf"
    with SSHNode(gateway) as ssh:
        code, config = ssh.run(f"cat {shlex.quote(filename)}", timeout=20)
        configured = code == 0
        if not configured:
            config = ""
        _, gateway_status = ssh.run("docker inspect -f '{{.State.Status}}' yunzhou-platform-gateway 2>/dev/null || printf missing", timeout=20)
    upstreams = re.findall(r"(?m)^\s*server\s+([^;\s]+)\s+max_fails=", config) if configured else []
    if not upstreams and configured:
        direct = re.search(r"proxy_pass\s+http://([^;\s]+);", config)
        if direct and not direct.group(1).startswith("yunzhou_"):
            upstreams = [direct.group(1)]
    return {
        "gateway_node": gateway.name, "gateway_address": gateway.public_address or gateway.host,
        "configured": configured, "routing_mode": "nginx" if configured else "direct",
        "config_path": filename if configured else None, "container": "yunzhou-platform-gateway",
        "container_status": gateway_status.strip(),
        "upstream": "、".join(f"http://{value}" for value in upstreams) or f"http://{target.host}:{item.host_port}",
        "upstreams": upstreams, "replica_count": len(upstreams) if upstreams else 1,
        "platform_url": item.access_url, "domain": project.domain if project else None,
        "http_port": domain_config.http_port if domain_config else 80,
        "https_enabled": domain_config.https_enabled if domain_config else False,
        "https_port": domain_config.https_port if domain_config else 443,
        "redirect_https": domain_config.redirect_https if domain_config else True,
        "certificate_name": domain_config.certificate_name if domain_config else None,
        "config": config.strip(),
    }


@router.get("/api/deployments/{item_id}/launch-config")
def deployment_launch_config(item_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    return deployment_launch_config_service(item_id, db)


@router.get("/api/deployments/{item_id}/runtime")
def deployment_runtime(item_id: str, refresh: bool = False, db: Session = Depends(get_db), _: User = Depends(current_user)):
    item = db.get(Deployment, item_id)
    if not item:
        raise HTTPException(404, "部署不存在")
    return runtime_snapshot(item, db, force=refresh)


@router.post("/api/deployments/{item_id}/restart")
def restart_deployment_runtime(item_id: str, body: dict, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return restart_deployment_runtime_action(item_id, str(body.get("container_name") or "").strip(), db, user)


def restart_deployment_runtime_action(item_id: str, requested: str, db: Session, user: User) -> dict:
    item = db.get(Deployment, item_id)
    if not item:
        raise HTTPException(404, "部署不存在")
    project, node = db.get(Project, item.project_id), db.get(Node, item.node_id)
    if not project or not node:
        raise HTTPException(404, "项目或部署服务器不存在")
    snapshot = runtime_snapshot(item, db)
    available = [str(row.get("name") or "") for row in snapshot.get("containers", []) if row.get("name")]
    if requested and requested not in available:
        raise HTTPException(404, "该容器不属于当前运行环境")
    targets = [requested] if requested else available
    if not targets:
        raise HTTPException(409, "当前没有可重启的容器")
    names = " ".join(shlex.quote(name) for name in targets)
    with SSHNode(node) as ssh:
        code, output = ssh.run(f"docker restart --time 20 {names}", timeout=max(40, 30 * len(targets)))
        if code:
            raise HTTPException(502, "重启失败：" + (output.strip()[:300] or "目标服务器未返回原因"))
        code, state = ssh.run("for c in " + names + "; do docker inspect -f '{{.Name}}={{.State.Running}}' \"$c\"; done", timeout=20)
    if code or "=false" in state.lower():
        raise HTTPException(502, "容器已执行重启，但有服务未能恢复运行，请查看部署详情日志")
    invalidate_runtime_cache(item.id)
    label = requested or f"全部 {len(targets)} 个容器"
    audit(db, user, "restart_runtime", "deployment", item.id, label)
    db.commit()
    return {"ok": True, "message": f"{label}已重启并恢复运行"}
