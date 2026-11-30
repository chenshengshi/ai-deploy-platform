"""Read-only project domain and effective gateway inspection routes."""

import json
import re
import shlex
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.x509.oid import NameOID
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy import desc, select, text
from sqlalchemy.orm import Session

from ..auth import current_user, require
from ..audit import audit
from ..certificates import _certificate_view, _matching_certificates, _save_shared_certificate
from ..config import decrypt, encrypt
from ..database import get_db
from ..deployer import configure_platform_gateway, platform_gateway_node
from ..models import CertificateStore, DeployStatus, Deployment, Node, Project, ProjectDomainConfig, Role, User
from ..ssh import SSHNode
from .gateway_services import ensure_domain_ports_available, existing_project_gateway_targets, project_gateway_targets, runtime_service_gateway_routes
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


def _certificate_covers_domain(certificate_pem: str, domain: str) -> bool:
    cert = x509.load_pem_x509_certificate(certificate_pem.encode())
    try:
        names = list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        names = [value.value for value in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    domain = domain.lower()
    return any(domain == name.lower() or (name.startswith("*.") and domain.endswith(name[1:].lower()) and domain.count(".") == name.count(".")) for name in names)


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


@router.post("/api/projects/{item_id}/domain-config")
async def save_project_domain_config(item_id: str, domain: str = Form(default=""), http_port: int = Form(default=80), https_enabled: bool = Form(default=False), https_port: int = Form(default=443), redirect_https: bool = Form(default=True), gateway_mode: str = Form(default="auto"), custom_routes_json: str = Form(default="[]"), proxy_read_timeout: int = Form(default=300), client_max_body_mb: int = Form(default=50), visit_path: str = Form(default=""), certificate_id: str = Form(default=""), certificate: UploadFile | None = File(default=None), private_key: UploadFile | None = File(default=None), db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    domain = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0].split(":")[0]
    if domain and not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
        raise HTTPException(400, "域名格式不正确")
    if not 1 <= http_port <= 65535 or not 1 <= https_port <= 65535 or (https_enabled and http_port == https_port):
        raise HTTPException(400, "HTTP/HTTPS 端口配置不正确")
    if gateway_mode not in {"auto", "custom"} or not 1 <= proxy_read_timeout <= 3600 or not 1 <= client_max_body_mb <= 2048:
        raise HTTPException(400, "网关配置不正确")
    visit_path = normalize_visit_path(visit_path)
    try:
        custom_routes = json.loads(custom_routes_json or "[]")
    except Exception:
        raise HTTPException(400, "自定义路由格式不正确")
    if not isinstance(custom_routes, list) or len(custom_routes) > 20:
        raise HTTPException(400, "自定义路由最多支持 20 条")
    normalized_routes = []
    for route in custom_routes:
        path, service = str((route or {}).get("path") or "").strip(), str((route or {}).get("service") or "").strip()
        if not re.fullmatch(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*", path) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", service):
            raise HTTPException(400, f"自定义路由不正确：{path or '空路径'}")
        normalized_routes.append({"path": path, "service": service, "strip_prefix": bool((route or {}).get("strip_prefix", False))})
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('domain-config-listeners'))"))
    ensure_domain_ports_available(db, item_id, domain, http_port, https_enabled, https_port)
    config = db.get(ProjectDomainConfig, item_id) or ProjectDomainConfig(project_id=item_id)
    cert_text, key_text = decrypt(config.certificate_encrypted), decrypt(config.private_key_encrypted)
    selected_certificate = db.get(CertificateStore, certificate_id) if certificate_id else (db.get(CertificateStore, config.certificate_id) if config.certificate_id else None)
    if selected_certificate:
        cert_text, key_text, config.certificate_name = decrypt(selected_certificate.certificate_encrypted), decrypt(selected_certificate.private_key_encrypted), selected_certificate.name
    if certificate and certificate.filename:
        raw = await certificate.read()
        if len(raw) > 2_000_000:
            raise HTTPException(400, "证书文件不能超过 2 MB")
        cert_text, config.certificate_name = raw.decode("utf-8", errors="strict"), certificate.filename
    if private_key and private_key.filename:
        raw = await private_key.read()
        if len(raw) > 2_000_000:
            raise HTTPException(400, "私钥文件不能超过 2 MB")
        key_text = raw.decode("utf-8", errors="strict")
    if certificate and certificate.filename and private_key and private_key.filename:
        try:
            selected_certificate = _save_shared_certificate(db, certificate.filename, cert_text, key_text)
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(400, "证书或私钥无法解析，请上传有效的 PEM 文件")
    elif https_enabled and not selected_certificate and domain:
        matches = _matching_certificates(db, domain)
        if matches:
            selected_certificate = matches[0]
            cert_text, key_text, config.certificate_name = decrypt(selected_certificate.certificate_encrypted), decrypt(selected_certificate.private_key_encrypted), selected_certificate.name
    if https_enabled:
        if not domain or not cert_text or "BEGIN CERTIFICATE" not in cert_text or not key_text or "PRIVATE KEY" not in key_text:
            raise HTTPException(400, "启用 SSL 前请填写域名并上传 PEM 格式的证书和私钥")
        try:
            if not _certificate_covers_domain(cert_text, domain):
                raise HTTPException(400, f"当前证书不包含域名 {domain}，请上传匹配该域名的证书")
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(400, "SSL 证书无法解析，请上传有效的 PEM 证书")
    elif not domain:
        cert_text, key_text, selected_certificate, config.certificate_name = "", "", None, None
    item.domain, item.visit_path = domain or None, visit_path
    config.http_port, config.https_enabled, config.https_port, config.redirect_https = http_port, https_enabled, https_port, redirect_https
    config.gateway_mode, config.custom_routes_json = gateway_mode, json.dumps(normalized_routes, ensure_ascii=False)
    config.proxy_read_timeout, config.client_max_body_mb = proxy_read_timeout, client_max_body_mb
    config.certificate_encrypted, config.private_key_encrypted, config.certificate_id = encrypt(cert_text), encrypt(key_text), selected_certificate.id if selected_certificate else None
    db.add(config)
    db.flush()
    latest = db.scalar(select(Deployment).where(Deployment.project_id == item_id, Deployment.status == DeployStatus.success, Deployment.host_port.is_not(None)).order_by(desc(Deployment.created_at)).limit(1))
    if latest:
        node = db.get(Node, latest.node_id)
        if node:
            latest.access_url = configure_platform_gateway(db, latest, node, latest.host_port, domain or None, http_port=http_port, https_enabled=https_enabled and bool(domain), https_port=https_port, redirect_https=redirect_https, certificate=cert_text, private_key=key_text, upstreams=existing_project_gateway_targets(db, item_id) or project_gateway_targets(db, latest, node), route_groups=runtime_service_gateway_routes(db, item, latest, node) or None, strategy=item.load_balance_strategy)
    audit(db, user, "configure_domain", "project", item_id, f"domain={domain}; http={http_port}; https={https_enabled}:{https_port}; redirect={redirect_https}")
    db.commit()
    return get_project_domain_config(item_id, db, user)
