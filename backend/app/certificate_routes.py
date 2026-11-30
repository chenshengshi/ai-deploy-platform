"""Read-only and deletion routes for the shared certificate library."""

import json
from datetime import datetime

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .audit import audit
from .auth import current_user, require
from .certificates import _certificate_view, _domain_matches_pattern, _matching_certificates, _save_shared_certificate, _validated_certificate_material
from .database import get_db
from .models import CertificateStore, ProjectDomainConfig, Role, User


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
