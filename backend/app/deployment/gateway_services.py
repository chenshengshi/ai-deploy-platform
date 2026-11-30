"""Shared gateway target discovery and domain-listener validation."""

import json
import re
import shlex

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..deployer import deployment_compose_project_name, platform_gateway_node
from ..models import Deployment, Node, Project, ProjectDomainConfig, ProjectReplica
from ..runtime_topology import _route_groups_for_services
from .gateway import reconcile_runtime_frontend_routes
from .settings import get_deployment_settings
from ..ssh import SSHNode


def project_gateway_targets(db: Session, deployment: Deployment, node: Node) -> list[tuple[str, int]]:
    replicas = db.scalars(select(ProjectReplica).where(
        ProjectReplica.project_id == deployment.project_id,
        ProjectReplica.deployment_id == deployment.id,
        ProjectReplica.status == "running",
    ).order_by(ProjectReplica.created_at)).all()
    return [(node.host, deployment.host_port)] + [(node.host, item.host_port) for item in replicas]


def existing_project_gateway_targets(db: Session, project_id: str) -> list[tuple[str, int]]:
    gateway = platform_gateway_node(db)
    if not gateway:
        return []
    filename = f"/data/yunzhou-control/data/gateway/conf.d/project-{project_id}.conf"
    with SSHNode(gateway) as ssh:
        code, config = ssh.run(f"cat {shlex.quote(filename)}", timeout=20)
    if code:
        return []
    targets = re.findall(r"(?m)^\s*server\s+([a-zA-Z0-9_.-]+):(\d+)\s+max_fails=", config)
    if not targets:
        direct = re.search(r"proxy_pass\s+http://([a-zA-Z0-9_.-]+):(\d+)\s*;", config)
        targets = [direct.groups()] if direct else []
    return list(dict.fromkeys((host, int(port)) for host, port in targets))


def runtime_service_gateway_routes(db: Session, project: Project, deployment: Deployment, node: Node) -> list[dict]:
    compose_project = deployment_compose_project_name(deployment, project)
    service_targets: dict[str, list[tuple[str, int]]] = {}
    try:
        with SSHNode(node) as ssh:
            code, output = ssh.run("docker ps --filter " + shlex.quote("label=com.docker.compose.project=" + compose_project) + " --format '{{.Names}}'", timeout=30)
            if code:
                return []
            for name in filter(None, map(str.strip, output.splitlines())):
                inspect_code, inspect_output = ssh.run("docker inspect -f " + shlex.quote('{{json .Config.Labels}}|{{json .NetworkSettings.Ports}}') + " " + shlex.quote(name), timeout=20)
                if inspect_code or "|" not in inspect_output:
                    continue
                labels_text, ports_text = inspect_output.strip().split("|", 1)
                try:
                    labels, ports = json.loads(labels_text) or {}, json.loads(ports_text) or {}
                except json.JSONDecodeError:
                    continue
                service = str(labels.get("com.docker.compose.service") or labels.get("yunzhou.service") or "")
                if not service:
                    continue
                for bindings in ports.values():
                    for binding in bindings or []:
                        host_port = str(binding.get("HostPort") or "")
                        if host_port.isdigit():
                            service_targets.setdefault(service, []).append((node.host, int(host_port)))
                            break
                    if service_targets.get(service):
                        break
    except Exception:
        return []
    for row in db.scalars(select(ProjectReplica).where(
        ProjectReplica.project_id == project.id,
        ProjectReplica.deployment_id == deployment.id,
        ProjectReplica.status == "running",
    )).all():
        if row.service_name and row.host_port:
            service_targets.setdefault(row.service_name, []).append((node.host, row.host_port))
    for service, targets in service_targets.items():
        service_targets[service] = list(dict.fromkeys(targets))
    groups, _ = reconcile_runtime_frontend_routes(_route_groups_for_services(project, service_targets))
    return groups or []


def ensure_domain_ports_available(db: Session, project_id: str, domain: str, http_port: int, https_enabled: bool, https_port: int) -> None:
    if not domain:
        return
    defaults = get_deployment_settings(db)
    requested = [("HTTP", http_port)] + ([("HTTPS", https_port)] if https_enabled else [])
    projects = db.scalars(select(Project).where(Project.id != project_id, func.lower(Project.domain) == domain.lower())).all()
    for other in projects:
        other_config = db.get(ProjectDomainConfig, other.id)
        occupied = [("HTTP", other_config.http_port if other_config else defaults.default_domain_http_port)]
        if other_config and other_config.https_enabled:
            occupied.append(("HTTPS", other_config.https_port))
        for requested_protocol, requested_port in requested:
            for occupied_protocol, occupied_port in occupied:
                if requested_port == occupied_port:
                    raise HTTPException(409, f"域名 {domain} 的 {requested_protocol} 端口 {requested_port} 与项目“{other.name}”的 {occupied_protocol} 入口冲突，请更换域名或端口")
