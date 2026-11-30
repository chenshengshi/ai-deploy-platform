"""Administrator controls for external-system deployment tokens."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..database import get_db
from ..models import OpenApiToken, Role, User
from ..schemas import OpenApiTokenCreate, OpenApiTokenOut, OpenApiTokenSecretOut
from .auth import token_digest


router = APIRouter()


def _issue_token() -> tuple[str, str]:
    value = "yzp_" + secrets.token_urlsafe(32)
    return value, value[:16]


def _expires_at(days: int | None):
    return None if days is None else datetime.now(timezone.utc) + timedelta(days=days)


def _token_view(item: OpenApiToken) -> dict:
    return {
        "id": item.id,
        "name": item.name,
        "token_prefix": item.token_prefix,
        "active": item.active,
        "expires_at": item.expires_at,
        "created_at": item.created_at,
        "last_used_at": item.last_used_at,
    }


@router.get("/api/settings/open-api/tokens", response_model=list[OpenApiTokenOut])
def list_open_api_tokens(
    db: Session = Depends(get_db), _: User = Depends(require(Role.admin)),
):
    return [_token_view(item) for item in db.scalars(select(OpenApiToken).order_by(OpenApiToken.created_at.desc())).all()]


@router.post("/api/settings/open-api/tokens", response_model=OpenApiTokenSecretOut)
def create_open_api_token(
    body: OpenApiTokenCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require(Role.admin)),
):
    name = body.name.strip()
    if db.scalar(select(OpenApiToken.id).where(OpenApiToken.name == name)):
        raise HTTPException(409, "Token 名称已存在")
    raw, prefix = _issue_token()
    item = OpenApiToken(
        name=name,
        token_prefix=prefix,
        token_hash=token_digest(raw),
        expires_at=_expires_at(body.expires_in_days),
        created_by=user.id,
    )
    db.add(item)
    audit(db, user, "create_open_api_token", "open_api_token", item.id, f"{name}; expires={'never' if item.expires_at is None else item.expires_at.date()}")
    db.commit()
    db.refresh(item)
    return {**_token_view(item), "token": raw}


@router.post("/api/settings/open-api/tokens/{item_id}/rotate", response_model=OpenApiTokenSecretOut)
def rotate_open_api_token(
    item_id: str,
    body: OpenApiTokenCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require(Role.admin)),
):
    item = db.get(OpenApiToken, item_id)
    if not item:
        raise HTTPException(404, "Token 不存在")
    raw, prefix = _issue_token()
    item.token_hash = token_digest(raw)
    item.token_prefix = prefix
    item.active = True
    item.expires_at = _expires_at(body.expires_in_days)
    item.last_used_at = None
    audit(db, user, "rotate_open_api_token", "open_api_token", item.id, item.name)
    db.commit()
    db.refresh(item)
    return {**_token_view(item), "token": raw}


@router.post("/api/settings/open-api/tokens/{item_id}/toggle", response_model=OpenApiTokenOut)
def toggle_open_api_token(
    item_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(require(Role.admin)),
):
    item = db.get(OpenApiToken, item_id)
    if not item:
        raise HTTPException(404, "Token 不存在")
    item.active = not item.active
    audit(db, user, "toggle_open_api_token", "open_api_token", item.id, f"{item.name}; active={item.active}")
    db.commit()
    db.refresh(item)
    return _token_view(item)


@router.delete("/api/settings/open-api/tokens/{item_id}")
def delete_open_api_token(
    item_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(require(Role.admin)),
):
    item = db.get(OpenApiToken, item_id)
    if not item:
        raise HTTPException(404, "Token 不存在")
    name = item.name
    db.delete(item)
    audit(db, user, "delete_open_api_token", "open_api_token", item_id, name)
    db.commit()
    return {"status": "deleted"}
