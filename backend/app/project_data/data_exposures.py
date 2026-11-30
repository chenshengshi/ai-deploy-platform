"""Managed MySQL/Redis external-access API and host-side enforcement."""

import base64
import hashlib
import ipaddress
import json
import re
import shlex
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session
import yaml

from ..audit import audit
from ..auth import require
from ..database import get_db
from ..deployer import platform_gateway_node, project_directory
from ..deployment.settings import get_deployment_settings
from ..models import DeployStatus, Deployment, Node, Project, Role, User
from ..ssh import SSHNode
from .managed_credentials import managed_credentials_service


router = APIRouter()


def _compose_service_for_data_type(documents: list[dict], service: str, preferred_host: str = "") -> str | None:
    """Resolve a logical MySQL/Redis credential to its actual Compose service.

    Projects often name a MySQL service ``db`` or ``database`` instead of
    ``mysql``.  An exposure override must extend that real service; adding a
    new logical ``mysql`` section makes an invalid Compose file because it has
    neither an image nor a build definition.
    """
    service = str(service or "").lower()
    # The application's own connection value is the strongest evidence.  It
    # commonly uses names such as db, arm or brm while the actual image still
    # happens to be MySQL/Redis.  Keep just the Compose hostname, not a URL.
    preferred_host = re.sub(r"^.*://", "", str(preferred_host or "").strip()).split("/")[0].split(":")[0].lower()
    matches = ("mysql", "mariadb") if service == "mysql" else ("redis",)
    preferred = []
    direct = []
    detected = []
    for document in documents:
        for name, definition in (document.get("services") or {}).items():
            if not isinstance(definition, dict):
                continue
            normalized = str(name).lower()
            evidence = normalized + " " + json.dumps(definition, ensure_ascii=False).lower()
            if preferred_host and normalized == preferred_host:
                preferred.append(str(name))
            elif normalized == service:
                direct.append(str(name))
            elif any(token in evidence for token in matches):
                detected.append(str(name))
    # A matching canonical service is the clearest ownership signal.  If it
    # does not exist, accept a single objectively matching service such as db.
    if preferred:
        return preferred[0]
    if direct:
        return direct[0]
    unique = list(dict.fromkeys(detected))
    return unique[0] if len(unique) == 1 else None


def _project_data_exposures(item: Project) -> dict[str, dict]:
    try:
        value = json.loads(item.data_exposure_json or "{}")
        return value if isinstance(value, dict) else {}
    except (TypeError, ValueError):
        return {}


def _active_compose_deployment(db: Session, project_id: str) -> Deployment | None:
    return db.scalar(select(Deployment).where(
        Deployment.project_id == project_id,
        Deployment.status == DeployStatus.success,
        Deployment.release.is_not(None),
    ).order_by(desc(Deployment.finished_at), desc(Deployment.created_at)))


def _exposure_result(item: Project, deployment: Deployment | None, db: Session) -> list[dict]:
    configs = _project_data_exposures(item)
    node = db.get(Node, deployment.node_id) if deployment else None
    gateway = platform_gateway_node(db)
    result = []
    for service in ("mysql", "redis"):
        config = configs.get(service) if isinstance(configs.get(service), dict) else {}
        enabled = bool(config.get("enabled"))
        mode = str(config.get("mode") or "direct")
        port = int(config.get("host_port") or 0)
        target_port = int(config.get("target_port") or port or 0)
        endpoint_node = gateway if mode == "gateway" and gateway else node
        public_host = (endpoint_node.public_address or endpoint_node.host) if endpoint_node else ""
        result.append({
            "service": service, "enabled": enabled, "bind_address": "0.0.0.0",
            "host_port": port or None, "public_host": public_host,
            "connection_address": f"{public_host}:{port}" if enabled and public_host and port else "",
            "mode": mode, "target_host": node.host if node else "",
            "target_port": target_port or None,
            "container_port": 3306 if service == "mysql" else 6379,
            "allow_cidrs": config.get("allow_cidrs") or ["0.0.0.0/0"],
            "node_name": node.name if node else "", "gateway_name": gateway.name if gateway else "",
            "updated_at": config.get("updated_at"),
        })
    return result


@router.get("/api/projects/{item_id}/data-exposures")
def get_project_data_exposures(
    item_id: str, db: Session = Depends(get_db),
    _: User = Depends(require(Role.admin, Role.deployer)),
):
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    return {"items": _exposure_result(item, _active_compose_deployment(db, item.id), db)}


def _next_external_data_port(db: Session, node: Node, requested: int | None = None) -> int:
    policy = get_deployment_settings(db)
    start, end = policy.external_port_start, policy.external_port_end
    reserved = {policy.default_domain_http_port, policy.default_domain_https_port, 22, 80, 443, 7080, 5000}
    for project in db.scalars(select(Project)).all():
        for config in _project_data_exposures(project).values():
            if isinstance(config, dict) and config.get("enabled") and config.get("host_port"):
                reserved.add(int(config["host_port"]))
    candidates = [requested] if requested else range(start, end + 1)
    for value in candidates:
        port = int(value or 0)
        if port < 1024 or port > 65535 or (not requested and port in reserved):
            continue
        with SSHNode(node) as ssh:
            code, _ = ssh.run(
                "(ss -ltnH 2>/dev/null | awk '{print $4}' | "
                f"grep -Eq ':{port}$') || (docker ps --format '{{{{.Ports}}}}' | grep -Eq '(^|[^0-9]){port}->')"
            )
        if code != 0:
            return port
    if requested:
        raise HTTPException(409, f"端口 {requested} 已被占用，请换一个端口")
    raise HTTPException(409, "外部访问端口池已用完，请在系统设置中扩大端口范围")


def _next_internal_data_port(db: Session, node: Node, requested: int | None = None) -> int:
    policy = get_deployment_settings(db)
    start, end = policy.internal_port_start, policy.internal_port_end
    reserved = set(db.scalars(select(Deployment.host_port).where(
        Deployment.node_id == node.id, Deployment.host_port.is_not(None),
        Deployment.status.in_([DeployStatus.queued, DeployStatus.running, DeployStatus.success]),
    )).all())
    for project in db.scalars(select(Project)).all():
        for config in _project_data_exposures(project).values():
            if isinstance(config, dict) and config.get("enabled") and config.get("target_port"):
                reserved.add(int(config["target_port"]))
    candidates = [requested] if requested else range(start, end + 1)
    for value in candidates:
        port = int(value or 0)
        if port < 1024 or port > 65535 or (not requested and port in reserved):
            continue
        with SSHNode(node) as ssh:
            code, _ = ssh.run(
                "(ss -ltnH 2>/dev/null | awk '{print $4}' | "
                f"grep -Eq ':{port}$') || (docker ps --format '{{{{.Ports}}}}' | grep -Eq '(^|[^0-9]){port}->')"
            )
        if code != 0:
            return port
    if requested:
        raise HTTPException(409, f"内网实例端口 {requested} 已被占用")
    raise HTTPException(409, "内网实例端口池已用完，请在系统设置中扩大端口范围")


def _apply_data_exposure(item: Project, deployment: Deployment, node: Node, configs: dict[str, dict],
                         changed_service: str, old_config: dict, gateway: Node | None,
                         credential_hosts: dict[str, str] | None = None) -> None:
    release_dir = f"{node.work_dir.rstrip('/')}/{project_directory(item)}/{deployment.release}"
    legacy_dir = f"{node.work_dir.rstrip('/')}/{item.name}/{deployment.release}"
    compose_names = [".yunzhou.ai.compose.yml", ".yunzhou.compose.yml", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"]
    target_ports = {"mysql": 3306, "redis": 6379}
    chain = "YZD" + hashlib.sha256(f"{item.id}:{changed_service}".encode()).hexdigest()[:10].upper()
    old_port = int(old_config.get("target_port") or old_config.get("host_port") or 0)
    cfg = configs.get(changed_service) or {}
    new_port = int(cfg.get("target_port") or cfg.get("host_port") or 0)
    public_port = int(cfg.get("host_port") or 0)
    cidrs = cfg.get("allow_cidrs") or ["0.0.0.0/0"]
    target_cidrs = [f"{gateway.host}/32"] if str(cfg.get("mode") or "direct") == "gateway" and gateway and gateway.id != node.id else cidrs
    with SSHNode(node) as ssh:
        _, actual = ssh.run(f"if [ -d {shlex.quote(release_dir)} ]; then printf %s {shlex.quote(release_dir)}; elif [ -d {shlex.quote(legacy_dir)} ]; then printf %s {shlex.quote(legacy_dir)}; fi")
        actual = actual.strip()
        if not actual:
            raise HTTPException(409, "当前线上版本目录不存在，请先重新部署项目")
        main_file = next((name for name in compose_names if ssh.run(f"test -f {shlex.quote(actual + '/' + name)}")[0] == 0), "")
        if not main_file:
            raise HTTPException(409, "当前项目不是 Compose 多服务部署，无法开放数据服务端口")
        document_names = list(dict.fromkeys([main_file, ".yunzhou.data.yml"]))
        documents = []
        for name in document_names:
            code, text = ssh.run(f"test -f {shlex.quote(actual + '/' + name)} && cat {shlex.quote(actual + '/' + name)}")
            if code or not text.strip():
                continue
            try:
                value = yaml.safe_load(text) or {}
            except yaml.YAMLError as exc:
                raise HTTPException(409, f"无法读取运行版本的 Compose 文件 {name}：{exc}")
            if isinstance(value, dict):
                documents.append(value)
        enabled = {
            name: cfg for name, cfg in configs.items()
            if name in target_ports and isinstance(cfg, dict) and cfg.get("enabled") and cfg.get("host_port")
        }
        runtime_services = {
            name: _compose_service_for_data_type(documents, name, (credential_hosts or {}).get(name, ""))
            for name in enabled
        }
        changed_runtime_service = _compose_service_for_data_type(
            documents, changed_service, (credential_hosts or {}).get(changed_service, ""),
        )
        unresolved = [name.upper() for name, actual_name in runtime_services.items() if not actual_name]
        if unresolved:
            raise HTTPException(409, "当前运行版本未识别到 " + "、".join(unresolved) + " 容器，无法开放外部访问")
        if not changed_runtime_service:
            raise HTTPException(409, f"当前运行版本未识别到 {changed_service.upper()} 容器，无法开放外部访问")
        lines = ["services:"]
        for name, cfg in enabled.items():
            mapped_port = int(cfg.get("target_port") or cfg["host_port"])
            lines.extend([
                f"  {runtime_services[name]}:",
                "    ports:",
                f"      - \"0.0.0.0:{mapped_port}:{target_ports[name]}\"",
            ])
        encoded = base64.b64encode(("\n".join(lines) + "\n").encode()).decode()
        override_path = actual + "/.yunzhou.external-access.yml"
        command = f"printf %s {shlex.quote(encoded)} | base64 -d > {shlex.quote(override_path)}" if enabled else f"rm -f -- {shlex.quote(override_path)}"
        code, output = ssh.run(command)
        if code:
            raise HTTPException(502, "写入外部访问配置失败：" + output[-500:])
        files = [main_file]
        if ".yunzhou.data.yml" != main_file and ssh.run(f"test -f {shlex.quote(actual + '/.yunzhou.data.yml')}")[0] == 0:
            files.append(".yunzhou.data.yml")
        if ssh.run(f"test -f {shlex.quote(actual + '/.yunzhou.images.yml')}")[0] == 0:
            files.append(".yunzhou.images.yml")
        if enabled:
            files.append(".yunzhou.external-access.yml")
        args = " ".join(f"-f {shlex.quote(name)}" for name in files)
        code, output = ssh.run(f"cd {shlex.quote(actual)} && docker compose -p {shlex.quote('yz-' + item.slug)} {args} up -d --no-deps --force-recreate {shlex.quote(changed_runtime_service or changed_service)}", timeout=180)
        if code:
            raise HTTPException(502, "应用端口映射失败：" + output[-1200:])
        cleanup = f"iptables -D DOCKER-USER -p tcp --dport {old_port or new_port} -j {chain} 2>/dev/null || true; iptables -F {chain} 2>/dev/null || true; iptables -X {chain} 2>/dev/null || true"
        ssh.run(cleanup)
        if cfg.get("enabled"):
            rules = "; ".join(f"iptables -A {chain} -s {shlex.quote(cidr)} -j RETURN" for cidr in target_cidrs)
            code, output = ssh.run(f"iptables -N {chain} 2>/dev/null || true; iptables -F {chain}; {rules}; iptables -A {chain} -j DROP; iptables -I DOCKER-USER 1 -p tcp --dport {new_port} -j {chain}")
            if code:
                raise HTTPException(502, "端口已映射，但访问范围设置失败：" + output[-800:])
    if gateway and gateway.id != node.id:
        nat_chain = "YZN" + hashlib.sha256(f"{item.id}:{changed_service}".encode()).hexdigest()[:10].upper()
        filter_chain = "YZF" + hashlib.sha256(f"{item.id}:{changed_service}".encode()).hexdigest()[:10].upper()
        old_gateway_port = int(old_config.get("host_port") or public_port or 0)
        old_target_port = int(old_config.get("target_port") or old_config.get("host_port") or new_port or 0)
        with SSHNode(gateway) as gateway_ssh:
            cleanup_gateway = f"iptables -t nat -D PREROUTING -p tcp --dport {old_gateway_port} -j {nat_chain} 2>/dev/null || true; iptables -t nat -D POSTROUTING -p tcp -d {shlex.quote(node.host)} --dport {old_target_port} -j MASQUERADE 2>/dev/null || true; iptables -D FORWARD -p tcp -d {shlex.quote(node.host)} --dport {old_target_port} -j {filter_chain} 2>/dev/null || true; iptables -t nat -F {nat_chain} 2>/dev/null || true; iptables -t nat -X {nat_chain} 2>/dev/null || true; iptables -F {filter_chain} 2>/dev/null || true; iptables -X {filter_chain} 2>/dev/null || true"
            gateway_ssh.run(cleanup_gateway)
            if cfg.get("enabled") and str(cfg.get("mode") or "direct") == "gateway":
                allow_rules = "; ".join(f"iptables -A {filter_chain} -s {shlex.quote(cidr)} -j ACCEPT" for cidr in cidrs)
                relay = f"sysctl -w net.ipv4.ip_forward=1 >/dev/null; iptables -t nat -N {nat_chain} 2>/dev/null || true; iptables -t nat -F {nat_chain}; iptables -t nat -A {nat_chain} -j DNAT --to-destination {shlex.quote(node.host)}:{new_port}; iptables -t nat -I PREROUTING 1 -p tcp --dport {public_port} -j {nat_chain}; iptables -t nat -I POSTROUTING 1 -p tcp -d {shlex.quote(node.host)} --dport {new_port} -j MASQUERADE; iptables -N {filter_chain} 2>/dev/null || true; iptables -F {filter_chain}; {allow_rules}; iptables -A {filter_chain} -j DROP; iptables -I FORWARD 1 -p tcp -d {shlex.quote(node.host)} --dport {new_port} -j {filter_chain}"
                code, output = gateway_ssh.run(relay)
                if code:
                    raise HTTPException(502, "平台 TCP 转发应用失败：" + output[-800:])


@router.put("/api/projects/{item_id}/data-exposures/{service}")
def update_project_data_exposure(item_id: str, service: str, body: dict, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    service = service.lower().strip()
    if service not in {"mysql", "redis"}:
        raise HTTPException(400, "只支持 MySQL 或 Redis")
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    deployment = _active_compose_deployment(db, item.id)
    if not deployment:
        raise HTTPException(409, "项目当前没有可调整的线上 Compose 版本")
    node = db.get(Node, deployment.node_id)
    if not node:
        raise HTTPException(409, "线上服务器不存在")
    credentials = managed_credentials_service(item.id, db, user)["items"]
    if service not in {row["service"] for row in credentials}:
        raise HTTPException(409, f"{service.upper()} 不是平台为该项目创建的服务，不能在这里开放端口")
    enabled, mode = bool(body.get("enabled")), "gateway"
    gateway = platform_gateway_node(db)
    if not gateway:
        raise HTTPException(409, "没有配置可用的公网平台节点，无法开启平台转发")
    raw_cidrs = body.get("allow_cidrs") or ["0.0.0.0/0"]
    if isinstance(raw_cidrs, str):
        raw_cidrs = re.split(r"[,\s]+", raw_cidrs.strip())
    cidrs = []
    for raw in raw_cidrs:
        if not str(raw).strip():
            continue
        try:
            cidrs.append(str(ipaddress.ip_network(str(raw).strip(), strict=False)))
        except ValueError:
            raise HTTPException(400, f"允许访问地址格式错误：{raw}")
    if enabled and not cidrs:
        raise HTTPException(400, "请至少填写一个允许访问的 IP 或网段")
    configs, old_config = _project_data_exposures(item), dict(_project_data_exposures(item).get(service) or {})
    old_mode = str(old_config.get("mode") or "direct")
    host_port = target_port = None
    if enabled:
        if old_config.get("enabled") and old_mode == "gateway" and old_config.get("host_port") and old_config.get("target_port"):
            host_port, target_port = int(old_config["host_port"]), int(old_config["target_port"])
        else:
            host_port, target_port = _next_external_data_port(db, gateway), _next_internal_data_port(db, node)
        configs[service] = {"enabled": True, "host_port": host_port, "target_port": target_port, "allow_cidrs": cidrs, "mode": mode, "updated_at": datetime.now(timezone.utc).isoformat(), "node_id": node.id}
    else:
        configs[service] = {"enabled": False, "host_port": old_config.get("host_port"), "target_port": old_config.get("target_port"), "allow_cidrs": old_config.get("allow_cidrs") or cidrs, "mode": mode, "updated_at": datetime.now(timezone.utc).isoformat(), "node_id": node.id}
    credential_hosts = {
        str(row.get("service") or "").lower(): str(row.get("host") or "")
        for row in credentials if row.get("service")
    }
    _apply_data_exposure(item, deployment, node, configs, service, old_config, gateway, credential_hosts)
    item.data_exposure_json = json.dumps(configs, ensure_ascii=False)
    audit(db, user, "update_data_exposure", "project", item.id, f"service={service}; enabled={enabled}; public_port={host_port or ''}; target_port={target_port or ''}; cidrs={','.join(cidrs)}")
    db.commit()
    return {"ok": True, "items": _exposure_result(item, deployment, db)}
