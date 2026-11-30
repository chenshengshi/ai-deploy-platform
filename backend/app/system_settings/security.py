"""Security policy settings and gateway allowlist."""

import ipaddress
import re
import shlex
import uuid
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..database import get_db
from ..deployer import platform_gateway_node
from ..models import Role, SecurityConfig, User
from ..schemas import SecuritySettingsIn, SecuritySettingsOut
from ..ssh import SSHNode

router = APIRouter()


def get_security_config(db: Session) -> SecurityConfig:
    row = db.get(SecurityConfig, "default")
    if not row:
        row = SecurityConfig(id="default")
        db.add(row)
        db.commit()
        db.refresh(row)
    elif row.china_ip_source_url in {
        "https://www.ipdeny.com/ipblocks/data/countries/cn.zone",
        "http://www.ipdeny.com/ipblocks/data/countries/cn.zone",
    }:
        row.china_ip_source_url = "https://ispip.clang.cn/all_cn_cidr.html"
        db.commit()
        db.refresh(row)
    return row


def security_config_view(row: SecurityConfig) -> SecuritySettingsOut:
    data = {key: getattr(row, key) for key in SecuritySettingsIn.model_fields}
    return SecuritySettingsOut(
        **data,
        china_ip_count=len([line for line in (row.china_ip_cidrs or "").splitlines() if line.strip()]),
        source_updated_at=row.source_updated_at,
        updated_at=row.updated_at,
    )


def fetch_china_ip_cidrs(source_url: str) -> list[str]:
    try:
        with httpx.Client(timeout=30, follow_redirects=True) as client:
            response = client.get(source_url)
            response.raise_for_status()
    except Exception as exc:
        raise HTTPException(502, f"中国 IP 网段下载失败：{exc}")
    # The canonical source is an HTML page. Extract candidates rather than
    # assuming one CIDR per line, while still supporting plain-text sources.
    candidates = re.findall(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![0-9.])", response.text)
    networks: list[str] = []
    for value in candidates:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        if network.version == 4:
            networks.append(str(network))
    networks = list(dict.fromkeys(networks))
    if not networks:
        raise HTTPException(502, "中国 IP 数据源没有返回有效的 IPv4 网段")
    return networks


def apply_china_ip_allowlist(db: Session, row: SecurityConfig) -> None:
    node = platform_gateway_node(db)
    if not node:
        raise HTTPException(409, "未找到平台网关所在服务器")
    path = "/data/yunzhou-control/data/gateway/conf.d/00-platform-allowlist.conf"
    if row.china_ip_allowlist_enabled:
        cidrs = [line.strip() for line in (row.china_ip_cidrs or "").splitlines() if line.strip()]
        if not cidrs:
            raise HTTPException(409, "请先更新中国 IP 白名单，再启用访问限制")
        trusted = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        content = "# Managed by Yunzhou\n" + "".join(f"allow {item};\n" for item in trusted + cidrs) + "deny all;\n"
    else:
        content = "# China IP allowlist disabled; managed by Yunzhou\n"
    # China allowlists are large (often >100 KiB). Embedding the whole file in
    # an SSH exec command can exceed the server/channel command-size limit and
    # close the connection with EOF. Upload it over SFTP, then keep the remote
    # activation command small and atomic.
    temporary_path = f"/tmp/yunzhou-allowlist-{uuid.uuid4().hex}.conf"
    command = (
        "mkdir -p /data/yunzhou-control/data/gateway/conf.d; "
        f"cp {shlex.quote(path)} {shlex.quote(path)}.bak 2>/dev/null || true; "
        f"mv {shlex.quote(temporary_path)} {shlex.quote(path)}; "
        "if docker ps --format '{{.Names}}' | grep -qx yunzhou-platform-gateway; then "
        "if ! docker exec yunzhou-platform-gateway nginx -t; then "
        f"test -f {shlex.quote(path)}.bak && mv {shlex.quote(path)}.bak {shlex.quote(path)} || rm -f {shlex.quote(path)}; exit 43; fi; "
        "docker exec yunzhou-platform-gateway nginx -s reload; fi; "
        f"rm -f {shlex.quote(path)}.bak"
    )
    try:
        with SSHNode(node) as ssh:
            sftp = ssh.client.open_sftp()
            try:
                with sftp.open(temporary_path, "w") as handle:
                    handle.write(content)
            finally:
                sftp.close()
            code, output = ssh.run(command, timeout=60)
    except Exception as exc:
        raise HTTPException(502, f"无法连接平台网关服务器：{exc}")
    if code:
        raise HTTPException(502, "中国 IP 白名单应用失败，已恢复原配置：" + output[-500:])


@router.get("/api/settings/security", response_model=SecuritySettingsOut)
def read_security_settings(db: Session = Depends(get_db), _: User = Depends(require(Role.admin))):
    return security_config_view(get_security_config(db))


@router.put("/api/settings/security", response_model=SecuritySettingsOut)
def update_security_settings(body: SecuritySettingsIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    if body.password_max_age_days and body.password_min_age_days > body.password_max_age_days:
        raise HTTPException(400, "密码最短使用时间不能大于密码有效期")
    row = get_security_config(db)
    for key, value in body.model_dump().items():
        setattr(row, key, value.strip() if isinstance(value, str) else value)
    if row.china_ip_allowlist_enabled and not (row.china_ip_cidrs or "").strip():
        networks = fetch_china_ip_cidrs(row.china_ip_source_url)
        row.china_ip_cidrs = "\n".join(networks) + "\n"
        row.source_updated_at = datetime.now(timezone.utc)
    try:
        apply_china_ip_allowlist(db, row)
    except Exception:
        db.rollback()
        raise
    db.add(row)
    db.flush()
    audit(db, user, "update_security_settings", "system", "security", "china_allowlist=enabled" if row.china_ip_allowlist_enabled else "china_allowlist=disabled")
    db.commit()
    db.refresh(row)
    return security_config_view(row)


@router.post("/api/settings/security/china-ip/update", response_model=SecuritySettingsOut)
def update_china_ip_allowlist(db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    row = get_security_config(db)
    networks = fetch_china_ip_cidrs(row.china_ip_source_url)
    row.china_ip_cidrs = "\n".join(networks) + "\n"
    row.source_updated_at = datetime.now(timezone.utc)
    if row.china_ip_allowlist_enabled:
        try:
            apply_china_ip_allowlist(db, row)
        except Exception:
            db.rollback()
            raise
    db.add(row)
    db.flush()
    audit(db, user, "update_china_ip_allowlist", "system", "security", f"cidrs={len(networks)}")
    db.commit()
    db.refresh(row)
    return security_config_view(row)


@router.get("/api/settings/security/china-ip/download")
def download_china_ip_allowlist(db: Session = Depends(get_db), _: User = Depends(require(Role.admin))):
    row = get_security_config(db)
    cidrs = [line.strip() for line in (row.china_ip_cidrs or "").splitlines() if line.strip()]
    content = "# Generated by Yunzhou from " + row.china_ip_source_url + "\n"
    content += "".join(f"allow {item};\n" for item in cidrs)
    content += "deny all;\n"
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="blockips.conf"'},
    )

