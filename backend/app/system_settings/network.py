"""System application proxy settings and non-destructive connectivity checks."""

from __future__ import annotations

import time

import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..config import decrypt, encrypt
from ..database import get_db
from ..deployer import platform_gateway_node
from ..models import Node, Role, SystemProxy, User
from ..node_management import apply_node_docker_proxy
from ..proxy import get_proxy_config, proxy_with_auth
from ..schemas import ProxyConfigIn, ProxyConfigOut


router = APIRouter()
_REQUIRED_NO_PROXY = ["registry", "yunzhou.hub", "yunzhou.hub:5000"]


def proxy_view(item: SystemProxy | None) -> ProxyConfigOut:
    if not item:
        return ProxyConfigOut()
    no_proxy = ",".join(dict.fromkeys([value.strip() for value in (item.no_proxy or "").split(",") if value.strip()] + _REQUIRED_NO_PROXY))
    return ProxyConfigOut(
        id=item.id, enabled=item.enabled, http_proxy=item.http_proxy,
        https_proxy=item.https_proxy, proxy_username=item.proxy_username or "",
        has_proxy_password=bool(item.proxy_password_encrypted), no_proxy=no_proxy,
    )


@router.get("/api/settings/proxy", response_model=ProxyConfigOut)
def get_system_proxy(db: Session = Depends(get_db), _: User = Depends(require(Role.admin))):
    return proxy_view(get_proxy_config(db))


@router.put("/api/settings/proxy", response_model=ProxyConfigOut)
def set_system_proxy(body: ProxyConfigIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    if body.enabled and not (body.http_proxy or body.https_proxy):
        raise HTTPException(400, "启用代理时必须填写代理地址")
    item = get_proxy_config(db) or SystemProxy()
    no_proxy = ",".join(dict.fromkeys([value.strip() for value in body.no_proxy.split(",") if value.strip()] + _REQUIRED_NO_PROXY))
    item.enabled, item.http_proxy, item.https_proxy, item.no_proxy = body.enabled, body.http_proxy.strip(), body.https_proxy.strip(), no_proxy
    item.proxy_username = body.proxy_username.strip()
    if body.proxy_password:
        item.proxy_password_encrypted = encrypt(body.proxy_password)
    elif not item.proxy_username:
        item.proxy_password_encrypted = None
    db.add(item)
    db.flush()
    audit(db, user, "update_system_proxy", "system_proxy", item.id, "enabled" if item.enabled else "disabled")
    db.commit()
    db.refresh(item)
    # Docker consumes a generated systemd unit. Sync every enabled node after
    # persistence, so a saved NO_PROXY change cannot leave stale daemon state.
    enabled_nodes = db.scalars(select(Node).where(Node.docker_proxy_enabled == True)).all()  # noqa: E712
    gateway = platform_gateway_node(db)
    enabled_nodes.sort(key=lambda node: bool(gateway and node.id == gateway.id))
    sync_errors = []
    for node in enabled_nodes:
        try:
            apply_node_docker_proxy(node, db, item.enabled)
        except Exception as exc:
            node.docker_proxy_status = "error"
            node.docker_proxy_error = str(exc)
            sync_errors.append(f"{node.name}: {str(exc)[:180]}")
    db.commit()
    if sync_errors:
        raise HTTPException(502, "代理设置已保存，但以下服务器同步失败：" + "；".join(sync_errors))
    return proxy_view(item)


@router.post("/api/settings/proxy/test")
def test_system_proxy(body: ProxyConfigIn, db: Session = Depends(get_db), _: User = Depends(require(Role.admin))):
    saved = get_proxy_config(db)
    password = body.proxy_password or (decrypt(saved.proxy_password_encrypted) if saved and saved.proxy_username == body.proxy_username else "")
    proxy = proxy_with_auth(body.https_proxy or body.http_proxy, body.proxy_username.strip(), password or "")
    if not proxy:
        raise HTTPException(400, "请先填写 HTTP 或 HTTPS 代理地址")
    started = time.perf_counter()
    try:
        with httpx.Client(proxy=proxy, trust_env=False, timeout=8, verify=False) as client:
            response = client.get("https://www.gstatic.com/generate_204")
        elapsed = round((time.perf_counter() - started) * 1000)
        if 200 <= response.status_code < 400:
            message, severity = "代理通道可用，HTTPS 网络连通正常", "success"
        else:
            message, severity = f"代理已建立连接，但公共连通性地址返回 HTTP {response.status_code}", "warning"
        return {
            "ok": True, "route": "proxy", "detail": body.https_proxy or body.http_proxy,
            "status_code": response.status_code, "latency_ms": elapsed,
            "authenticated": True, "target_requires_auth": False,
            "severity": severity, "message": message,
        }
    except Exception as exc:
        if "407" in str(exc) or "Proxy Authentication Required" in str(exc):
            raise HTTPException(502, "代理服务器要求身份认证（HTTP 407），请展开“代理认证”填写用户名和密码") from exc
        raise HTTPException(502, f"代理地址不可用：{exc}") from exc
