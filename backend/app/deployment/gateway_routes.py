"""Read-only project domain and effective gateway inspection routes."""

import json
import re
import shlex
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.x509.oid import NameOID
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..auth import current_user, require
from ..audit import audit
from ..certificates import _certificate_view, _matching_certificates, _save_shared_certificate
from ..config import decrypt
from ..database import get_db
from ..deployer import configure_platform_gateway, platform_gateway_node
from ..models import CertificateStore, DeployStatus, Deployment, Node, Project, ProjectDomainConfig, Role, User
from ..ssh import SSHNode
from .gateway_services import existing_project_gateway_targets, project_gateway_targets, runtime_service_gateway_routes
from .settings import get_deployment_settings


router = APIRouter()


def normalize_visit_path(value: object) -> str:
    visit_path = str(value or "").strip()
    if not visit_path or visit_path == "/":
        return ""
    if len(visit_path) > 500 or "://" in visit_path or "\\" in visit_path or "\r" in visit_path or "\n" in visit_path:
        raise HTTPException(400, "访问入口格式不正确")
    if not visit_path.startswith("/"):
        visit_path = f"/{visit_path}"
    parsed = urlsplit(visit_path)
    if parsed.scheme or parsed.netloc:
        raise HTTPException(400, "访问入口只能填写站内路径")
    return visit_path


@router.get("/api/projects/{item_id}/domain-config")
def get_project_domain_config(item_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    config, deployment_settings = db.get(ProjectDomainConfig, item_id), get_deployment_settings(db)
    cert_domains, cert_expires_at = [], None
    shared = db.get(CertificateStore, config.certificate_id) if config and config.certificate_id else None
    if config and not shared and config.certificate_encrypted and config.private_key_encrypted:
        try:
            shared = _save_shared_certificate(db, config.certificate_name or "已迁移证书", decrypt(config.certificate_encrypted), decrypt(config.private_key_encrypted))
            config.certificate_id = shared.id
            db.commit()
        except Exception:
            shared = None
    if config and config.certificate_encrypted:
        try:
            cert = x509.load_pem_x509_certificate(decrypt(config.certificate_encrypted).encode())
            try:
                cert_domains = list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
            except x509.ExtensionNotFound:
                cert_domains = [value.value for value in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
            cert_expires_at = cert.not_valid_after_utc.isoformat()
        except Exception:
            pass
    latest = db.scalar(select(Deployment).where(Deployment.project_id == item_id, Deployment.status == DeployStatus.success).order_by(desc(Deployment.created_at)).limit(1))
    gateway_services, gateway_service_targets, auto_routes = [], {}, []
    if latest:
        node = db.get(Node, latest.node_id)
        if node:
            try:
                route_groups = runtime_service_gateway_routes(db, item, latest, node)
                gateway_services = [row["name"] for row in route_groups]
                for group in route_groups:
                    gateway_service_targets[str(group.get("name") or "")] = [f"{host}:{port}" for host, port in (group.get("targets") or [])]
                    for route in group.get("paths") or [{"path": group.get("path") or "/", "strip_prefix": False}]:
                        route = route if isinstance(route, dict) else {"path": route}
                        auto_routes.append({"path": str(route.get("path") or "/"), "service": str(group.get("name") or ""), "strip_prefix": bool(route.get("strip_prefix", False))})
            except Exception:
                gateway_services, gateway_service_targets, auto_routes = [], {}, []
    try:
        custom_routes = json.loads(config.custom_routes_json or "[]") if config else []
    except Exception:
        custom_routes = []
    return {"domain": item.domain or "", "visit_path": item.visit_path or "", "http_port": config.http_port if config else deployment_settings.default_domain_http_port, "https_enabled": config.https_enabled if config else False, "https_port": config.https_port if config else deployment_settings.default_domain_https_port, "redirect_https": config.redirect_https if config else True, "gateway_mode": config.gateway_mode if config else "auto", "custom_routes": custom_routes, "auto_routes": auto_routes, "proxy_read_timeout": config.proxy_read_timeout if config else 300, "client_max_body_mb": config.client_max_body_mb if config else 50, "gateway_services": gateway_services, "gateway_service_targets": gateway_service_targets, "has_certificate": bool(config and config.certificate_encrypted and config.private_key_encrypted), "certificate_name": config.certificate_name if config else None, "certificate_id": shared.id if shared else None, "certificate_domains": cert_domains, "certificate_expires_at": cert_expires_at, "available_certificates": [_certificate_view(value, db) for value in _matching_certificates(db, item.domain or "")] if item.domain else []}


@router.get("/api/projects/{item_id}/gateway-preview")
def get_project_gateway_preview(item_id: str, db: Session = Depends(get_db), _: User = Depends(require(Role.admin, Role.deployer))):
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    latest = db.scalar(select(Deployment).where(Deployment.project_id == item_id, Deployment.status == DeployStatus.success).order_by(desc(Deployment.created_at)).limit(1))
    if not latest:
        return {"generated": False, "message": "项目尚无成功运行的版本，部署完成后才会生成网关配置", "visit_path": item.visit_path or "", "routes": [], "config": ""}
    node = db.get(Node, latest.node_id)
    if not node:
        raise HTTPException(404, "部署节点不存在")
    groups = runtime_service_gateway_routes(db, item, latest, node)
    domain_config = db.get(ProjectDomainConfig, item_id)
    mode = domain_config.gateway_mode if domain_config else "auto"
    routes, group_map = [], {str(group.get("name") or ""): group for group in groups}
    source_routes = json.loads(domain_config.custom_routes_json or "[]") if mode == "custom" and domain_config else None
    if source_routes is not None:
        for route in source_routes:
            service, group = str(route.get("service") or ""), group_map.get(str(route.get("service") or "")) or {}
            routes.append({"path": str(route.get("path") or "/"), "service": service, "strip_prefix": bool(route.get("strip_prefix", False)), "targets": [f"{host}:{port}" for host, port in (group.get("targets") or [])]})
    else:
        for group in groups:
            for route in group.get("paths") or [{"path": group.get("path") or "/", "strip_prefix": False}]:
                route = route if isinstance(route, dict) else {"path": route}
                routes.append({"path": str(route.get("path") or "/"), "service": str(group.get("name") or ""), "strip_prefix": bool(route.get("strip_prefix", False)), "targets": [f"{host}:{port}" for host, port in (group.get("targets") or [])]})
    gateway, filename, generated_config = platform_gateway_node(db), f"/data/yunzhou-control/data/gateway/conf.d/project-{item_id}.conf", ""
    if gateway:
        try:
            with SSHNode(gateway) as ssh:
                code, output = ssh.run(f"cat {shlex.quote(filename)}", timeout=20)
                if code == 0:
                    generated_config = output[:200_000]
        except Exception as exc:
            return {"generated": False, "message": f"网关配置读取失败：{exc}", "mode": mode, "visit_path": item.visit_path or "", "routes": routes, "config": "", "config_path": filename}
    return {"generated": bool(generated_config), "message": "平台当前正在使用的配置" if generated_config else "尚未找到已生效的网关配置文件", "mode": mode, "access_url": latest.access_url, "visit_path": item.visit_path or "", "gateway_node": gateway.name if gateway else None, "gateway_address": (gateway.public_address or gateway.host) if gateway else None, "domain": item.domain or "", "http_port": domain_config.http_port if domain_config else 80, "https_enabled": domain_config.https_enabled if domain_config else False, "https_port": domain_config.https_port if domain_config else 443, "certificate_name": domain_config.certificate_name if domain_config else None, "config_path": filename, "routes": routes, "config": generated_config}


@router.put("/api/projects/{item_id}/gateway-policy")
def update_project_gateway_policy(item_id: str, body: dict, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    mode = str(body.get("gateway_mode") or "auto")
    if mode not in {"auto", "custom"}:
        raise HTTPException(400, "网关模式不正确")
    try:
        timeout, upload_mb = int(body.get("proxy_read_timeout") or 300), int(body.get("client_max_body_mb") or 50)
    except (TypeError, ValueError):
        raise HTTPException(400, "网关超时或上传大小格式不正确")
    if not 1 <= timeout <= 3600 or not 1 <= upload_mb <= 2048:
        raise HTTPException(400, "网关超时或上传大小超出允许范围")
    visit_path = normalize_visit_path(body.get("visit_path", item.visit_path or ""))
    latest = db.scalar(select(Deployment).where(Deployment.project_id == item_id, Deployment.status == DeployStatus.success, Deployment.host_port.is_not(None)).order_by(desc(Deployment.created_at)).limit(1))
    node = db.get(Node, latest.node_id) if latest else None
    groups = runtime_service_gateway_routes(db, item, latest, node) if latest and node else []
    services = {str(group.get("name") or "") for group in groups}
    raw_routes = body.get("custom_routes") or []
    if not isinstance(raw_routes, list) or len(raw_routes) > 20:
        raise HTTPException(400, "自定义路由最多支持 20 条")
    normalized_routes = []
    for route in raw_routes:
        path, service = str((route or {}).get("path") or "").strip(), str((route or {}).get("service") or "").strip()
        if not re.fullmatch(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*", path):
            raise HTTPException(400, f"路由路径不正确：{path or '空路径'}")
        if service not in services:
            raise HTTPException(400, f"目标服务不存在或未运行：{service or '未选择'}")
        normalized_routes.append({"path": path, "service": service, "strip_prefix": bool((route or {}).get("strip_prefix", False))})
    if mode == "custom" and not normalized_routes:
        raise HTTPException(400, "自定义路由至少需要一条规则")
    config = db.get(ProjectDomainConfig, item_id) or ProjectDomainConfig(project_id=item_id)
    config.gateway_mode, config.proxy_read_timeout, config.client_max_body_mb = mode, timeout, upload_mb
    if mode == "custom":
        config.custom_routes_json = json.dumps(normalized_routes, ensure_ascii=False)
    item.visit_path = visit_path
    db.add(config)
    db.flush()
    if latest and node:
        latest.access_url = configure_platform_gateway(db, latest, node, latest.host_port, item.domain, http_port=config.http_port, https_enabled=config.https_enabled and bool(item.domain), https_port=config.https_port, redirect_https=config.redirect_https, certificate=decrypt(config.certificate_encrypted), private_key=decrypt(config.private_key_encrypted), upstreams=existing_project_gateway_targets(db, item_id) or project_gateway_targets(db, latest, node), route_groups=groups or None, strategy=item.load_balance_strategy)
    audit(db, user, "update_gateway_policy", "project", item_id, f"mode={mode}; routes={len(normalized_routes)}; timeout={timeout}; upload_mb={upload_mb}")
    db.commit()
    return get_project_gateway_preview(item_id, db, user)
