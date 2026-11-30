"""Read-only and deletion routes for the shared certificate library."""

import json
from datetime import datetime

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from .audit import audit
from .auth import current_user, require
from .certificates import _certificate_view, _domain_matches_pattern, _matching_certificates, _save_shared_certificate, _validated_certificate_material
from .database import get_db
from .config import decrypt, encrypt
from .deployer import configure_platform_gateway
from .deployment.gateway_services import existing_project_gateway_targets, project_gateway_targets, runtime_service_gateway_routes
from .models import CertificateStore, DeployStatus, Deployment, Node, Project, ProjectDomainConfig, Role, User


router = APIRouter()


@router.post("/api/certificates")
async def upload_certificate(
    certificate: UploadFile = File(...),
    private_key: UploadFile = File(...),
    allow_domain_overlap: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(require(Role.admin, Role.deployer)),
):
    cert_raw, key_raw = await certificate.read(), await private_key.read()
    if len(cert_raw) > 2_000_000 or len(key_raw) > 2_000_000:
        raise HTTPException(400, "证书或私钥不能超过 2 MB")
    try:
        cert_text, key_text = cert_raw.decode(), key_raw.decode()
        _, domains, fingerprint = _validated_certificate_material(cert_text, key_text)
        identical = db.scalar(select(CertificateStore).where(CertificateStore.fingerprint == fingerprint))
        if not identical and not allow_domain_overlap:
            domain_set = {value.lower() for value in domains}
            matches = []
            for existing in db.scalars(select(CertificateStore).order_by(CertificateStore.expires_at.desc())).all():
                existing_domains = json.loads(existing.domains_json or "[]")
                overlaps = any(_domain_matches_pattern(domain, pattern) or _domain_matches_pattern(pattern, domain) for domain in domains for pattern in existing_domains)
                if overlaps:
                    exact_set = domain_set == {value.lower() for value in existing_domains}
                    references = int(db.scalar(select(func.count()).select_from(ProjectDomainConfig).where(ProjectDomainConfig.certificate_id == existing.id)) or 0)
                    matches.append((0 if references else 1, 0 if exact_set else 1, -references, existing))
            if matches:
                candidate = sorted(matches, key=lambda value: (value[0], value[1], value[2], -value[3].expires_at.timestamp()))[0][3]
                raise HTTPException(409, {"code": "certificate_domain_overlap", "message": "证书域名已存在，可更新原证书或另存为新证书", "candidate": _certificate_view(candidate, db), "matches": len(matches)})
        item = _save_shared_certificate(db, certificate.filename or "SSL 证书", cert_text, key_text)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(400, "证书或私钥无法解析，请上传有效的 PEM 文件")
    audit(db, user, "upload_certificate", "certificate", item.id, f"domains={item.domains_json}")
    db.commit()
    return _certificate_view(item, db)


@router.get("/api/certificates")
def list_certificates(domain: str = "", db: Session = Depends(get_db), _: User = Depends(current_user)):
    items = _matching_certificates(db, domain.strip().lower()) if domain.strip() else db.scalars(select(CertificateStore).order_by(CertificateStore.expires_at.desc())).all()
    auto_selected_ids = set()
    for item in items:
        for pattern in json.loads(item.domains_json or "[]"):
            probe = f"certificate-check{pattern[1:]}" if pattern.startswith("*.") else pattern
            matches = _matching_certificates(db, probe)
            if matches:
                auto_selected_ids.add(matches[0].id)
    views = [_certificate_view(item, db, item.id in auto_selected_ids) for item in items]
    return sorted(views, key=lambda value: (not bool(value["references"]), not value["auto_selected"], -datetime.fromisoformat(value["expires_at"]).timestamp()))


@router.delete("/api/certificates/{certificate_id}")
def delete_certificate(certificate_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    item = db.get(CertificateStore, certificate_id)
    if not item:
        raise HTTPException(404, "证书不存在")
    references = int(db.scalar(select(func.count()).select_from(ProjectDomainConfig).where(ProjectDomainConfig.certificate_id == item.id)) or 0)
    if references:
        raise HTTPException(409, f"该证书仍被 {references} 个项目使用，不能删除")
    db.delete(item)
    audit(db, user, "delete_certificate", "certificate", certificate_id, item.name)
    db.commit()
    return {"ok": True}


@router.put("/api/certificates/{certificate_id}")
async def update_certificate(certificate_id: str, certificate: UploadFile = File(...), private_key: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item = db.get(CertificateStore, certificate_id)
    if not item:
        raise HTTPException(404, "证书不存在")
    cert_raw, key_raw = await certificate.read(), await private_key.read()
    if len(cert_raw) > 2_000_000 or len(key_raw) > 2_000_000:
        raise HTTPException(400, "证书或私钥不能超过 2 MB")
    try:
        cert_text, key_text = cert_raw.decode(), key_raw.decode()
        cert, domains, fingerprint = _validated_certificate_material(cert_text, key_text)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(400, "证书或私钥无法解析，请上传有效的 PEM 文件")
    duplicate = db.scalar(select(CertificateStore).where(CertificateStore.fingerprint == fingerprint, CertificateStore.id != certificate_id))
    if duplicate:
        raise HTTPException(409, f"该证书已存在于证书库：{duplicate.name}")
    configs = db.scalars(select(ProjectDomainConfig).where(ProjectDomainConfig.certificate_id == certificate_id)).all()
    projects = {project.id: project for project in db.scalars(select(Project).where(Project.id.in_([value.project_id for value in configs]))).all()} if configs else {}
    uncovered = [projects[config.project_id].domain for config in configs if projects.get(config.project_id) and projects[config.project_id].domain and not any(_domain_matches_pattern(projects[config.project_id].domain, pattern) for pattern in domains)]
    if uncovered:
        raise HTTPException(400, "新证书不包含正在使用的域名：" + "、".join(sorted(set(uncovered))))
    old_cert, old_key = decrypt(item.certificate_encrypted), decrypt(item.private_key_encrypted)
    old_item = (item.name, item.domains_json, item.fingerprint, item.certificate_encrypted, item.private_key_encrypted, item.expires_at)
    old_configs = {config.project_id: (config.certificate_name, config.certificate_encrypted, config.private_key_encrypted) for config in configs}
    processed: list[tuple[Project, ProjectDomainConfig, Deployment, Node, list[dict], list[tuple[str, int]]]] = []
    try:
        item.name, item.domains_json, item.fingerprint = certificate.filename or item.name, json.dumps(domains, ensure_ascii=False), fingerprint
        item.certificate_encrypted, item.private_key_encrypted, item.expires_at = encrypt(cert_text), encrypt(key_text), cert.not_valid_after_utc
        for config in configs:
            project = projects.get(config.project_id)
            if not project:
                continue
            config.certificate_name, config.certificate_encrypted, config.private_key_encrypted = item.name, encrypt(cert_text), encrypt(key_text)
            latest = db.scalar(select(Deployment).where(Deployment.project_id == project.id, Deployment.status == DeployStatus.success, Deployment.host_port.is_not(None)).order_by(desc(Deployment.created_at)).limit(1))
            node = db.get(Node, latest.node_id) if latest else None
            if not latest or not node or not config.https_enabled or not project.domain:
                continue
            groups = runtime_service_gateway_routes(db, project, latest, node)
            targets = existing_project_gateway_targets(db, project.id) or project_gateway_targets(db, latest, node)
            latest.access_url = configure_platform_gateway(db, latest, node, latest.host_port, project.domain, http_port=config.http_port, https_enabled=True, https_port=config.https_port, redirect_https=config.redirect_https, certificate=cert_text, private_key=key_text, upstreams=targets, route_groups=groups or None, strategy=project.load_balance_strategy)
            processed.append((project, config, latest, node, groups, targets))
    except Exception as exc:
        item.name, item.domains_json, item.fingerprint, item.certificate_encrypted, item.private_key_encrypted, item.expires_at = old_item
        for config in configs:
            config.certificate_name, config.certificate_encrypted, config.private_key_encrypted = old_configs[config.project_id]
        db.flush()
        for project, config, latest, node, groups, targets in reversed(processed):
            try:
                configure_platform_gateway(db, latest, node, latest.host_port, project.domain, http_port=config.http_port, https_enabled=True, https_port=config.https_port, redirect_https=config.redirect_https, certificate=old_cert, private_key=old_key, upstreams=targets, route_groups=groups or None, strategy=project.load_balance_strategy)
            except Exception:
                pass
        db.rollback()
        raise HTTPException(502, f"新证书未能应用，已保留旧证书：{str(exc)[:240]}")
    audit(db, user, "update_certificate", "certificate", item.id, f"name={old_item[0]}->{item.name}; references={len(configs)}")
    db.commit()
    return _certificate_view(item, db)
