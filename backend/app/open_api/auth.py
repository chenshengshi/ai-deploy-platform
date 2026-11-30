"""Authentication helpers shared by all public integration endpoints."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import OpenApiToken


def token_digest(value: str) -> str:
    """Return a stable digest without persisting the bearer token itself."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def bearer_token(request: Request) -> str:
    value = request.headers.get("authorization", "")
    if not value.lower().startswith("bearer "):
        raise HTTPException(401, "缺少开放接口 Token")
    token = value.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(401, "缺少开放接口 Token")
    return token


def require_open_api_token(
    request: Request,
    db: Session = Depends(get_db),
) -> OpenApiToken:
    raw = bearer_token(request)
    digest = token_digest(raw)
    item = db.scalar(select(OpenApiToken).where(OpenApiToken.token_hash == digest))
    if not item or not hmac.compare_digest(item.token_hash, digest):
        raise HTTPException(401, "开放接口 Token 无效")
    now = datetime.now(timezone.utc)
    expires_at = item.expires_at
    if not item.active:
        raise HTTPException(401, "开放接口 Token 已停用")
    if expires_at and (expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)) <= now:
        raise HTTPException(401, "开放接口 Token 已过期")
    item.last_used_at = now
    db.commit()
    return item
