"""Read-only and deletion routes for the shared certificate library."""

import json
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .audit import audit
from .auth import current_user, require
from .certificates import _certificate_view, _matching_certificates
from .database import get_db
from .models import CertificateStore, ProjectDomainConfig, Role, User


router = APIRouter()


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
