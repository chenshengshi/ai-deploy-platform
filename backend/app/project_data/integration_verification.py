"""Read-only external database connection verification."""

import re
import shlex

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..database import get_db
from ..models import DeployStatus, Deployment, Node, Project, Role, User
from ..ssh import SSHNode

router = APIRouter()


@router.post("/api/projects/{item_id}/integration-test")
def test_project_integration(item_id: str, body: dict, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    project = db.get(Project, item_id)
    if not project:
        raise HTTPException(404, "项目不存在")
    service = str(body.get("service") or "").lower()
    node_id = str(body.get("node_id") or "")
    if not node_id:
        latest = db.scalar(select(Deployment).where(Deployment.project_id == item_id, Deployment.status == DeployStatus.success).order_by(desc(Deployment.created_at)).limit(1))
        node_id = latest.node_id if latest else ""
    node = db.get(Node, node_id) if node_id else None
    if not node:
        raise HTTPException(400, "请先选择用于测试的目标服务器")
    host = str(body.get("host") or "").strip()
    if not host or not re.fullmatch(r"[A-Za-z0-9_.:-]+", host):
        raise HTTPException(400, "请输入有效的服务地址")
    try:
        port = int(body.get("port") or (3306 if service == "mysql" else 5432 if service == "postgres" else 6379))
    except (TypeError, ValueError):
        raise HTTPException(400, "端口格式不正确")
    if not 1 <= port <= 65535:
        raise HTTPException(400, "端口范围不正确")
    try:
        with SSHNode(node, connect_timeout=8) as ssh:
            if service == "mysql":
                username, password, database = str(body.get("username") or "").strip(), str(body.get("password") or ""), str(body.get("database") or "").strip()
                if not username or not database:
                    raise HTTPException(400, "请填写数据库名称和 MySQL 用户名")
                cmd = (
                    "image=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^mysql:' | head -n1); "
                    "[ -n \"$image\" ] || exit 44; docker run --rm --pull=never --network host \"$image\" "
                    f"mysql --connect-timeout=6 -h {shlex.quote(host)} -P {port} -u {shlex.quote(username)} "
                    f"{shlex.quote('-p' + password)} -D {shlex.quote(database)} -Nse {shlex.quote('SELECT 1')}"
                )
                code, output = ssh.run(cmd, timeout=15)
                ok = code == 0 and output.strip().endswith("1")
            elif service == "postgres":
                username, password, database = str(body.get("username") or "").strip(), str(body.get("password") or ""), str(body.get("database") or "").strip()
                if not username or not database:
                    raise HTTPException(400, "请填写数据库名称和 PostgreSQL 用户名")
                cmd = (
                    "image=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^postgres:' | head -n1); "
                    "[ -n \"$image\" ] || exit 44; docker run --rm --pull=never --network host "
                    f"-e PGPASSWORD={shlex.quote(password)} \"$image\" psql -h {shlex.quote(host)} -p {port} "
                    f"-U {shlex.quote(username)} -d {shlex.quote(database)} -tAc {shlex.quote('SELECT 1')}"
                )
                code, output = ssh.run(cmd, timeout=15)
                ok = code == 0 and output.strip().endswith("1")
            elif service == "redis":
                password, database = str(body.get("password") or ""), str(body.get("database") or "0").strip() or "0"
                auth = f" -a {shlex.quote(password)}" if password else ""
                cmd = (
                    "image=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^redis:' | head -n1); "
                    "[ -n \"$image\" ] || exit 44; docker run --rm --pull=never --network host \"$image\" "
                    f"redis-cli --no-auth-warning -h {shlex.quote(host)} -p {port}{auth} -n {shlex.quote(database)} PING"
                )
                code, output = ssh.run(cmd, timeout=15)
                ok = code == 0 and "PONG" in output.upper()
            else:
                raise HTTPException(400, "不支持的服务类型")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502, f"无法从 {node.name} 发起连接测试：{str(exc)[:240]}")
    if not ok:
        if code == 44:
            raise HTTPException(409, f"目标服务器尚无可用的 {service.upper()} 客户端镜像，请先准备对应镜像后再测试")
        upper_output = (output or "").upper()
        if service == "mysql" and "1045" in upper_output:
            raise HTTPException(502, "MySQL 地址和端口可访问，但用户名或密码认证失败")
        if service == "mysql" and "1049" in upper_output:
            raise HTTPException(502, f"MySQL 连接和认证成功，但数据库“{database}”不存在或当前账号无权访问")
        if service == "mysql" and any(token in upper_output for token in ("2002", "2003", "CAN'T CONNECT")):
            raise HTTPException(502, "无法连接 MySQL，请检查地址、端口以及目标服务器网络")
        if service == "mysql" and "1130" in upper_output:
            raise HTTPException(502, "MySQL 已响应，但未允许该目标服务器远程登录")
        if service == "postgres" and any(token in upper_output for token in ("PASSWORD AUTHENTICATION FAILED", "NO PASSWORD SUPPLIED")):
            raise HTTPException(502, "PostgreSQL 地址可访问，但用户名或密码认证失败")
        if service == "postgres" and "DOES NOT EXIST" in upper_output:
            raise HTTPException(502, f"PostgreSQL 连接和认证成功，但数据库“{database}”不存在或当前账号无权访问")
        if service == "postgres" and any(token in upper_output for token in ("CONNECTION REFUSED", "COULD NOT CONNECT", "NO ROUTE TO HOST")):
            raise HTTPException(502, "无法连接 PostgreSQL，请检查地址、端口以及目标服务器网络")
        if service == "redis" and any(token in upper_output for token in ("WRONGPASS", "NOAUTH")):
            raise HTTPException(502, "Redis 已响应，但密码认证失败")
        if service == "redis" and any(token in upper_output for token in ("CONNECTION REFUSED", "COULD NOT CONNECT")):
            raise HTTPException(502, "无法连接 Redis，请检查地址、端口以及目标服务器网络")
        clean = re.sub(r"(?i)(password|using a password)[^\n]*", "认证信息已隐藏", output or "")
        raise HTTPException(502, f"{service.upper()} 连接失败：{clean.strip()[:240] or '请检查地址、端口和账号信息'}")
    audit(db, user, "test_integration", "project", project.id, f"{service}@{node.name}:ok")
    db.commit()
    return {"ok": True, "message": f"已从 {node.name} 验证 {service.upper()} 连接和认证均正常"}
