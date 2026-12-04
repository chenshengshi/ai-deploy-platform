"""Server node lifecycle, inspection, and Docker proxy configuration."""

from __future__ import annotations

import re
import shlex
from concurrent.futures import ThreadPoolExecutor, as_completed

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .audit import audit
from .auth import current_user, require
from .config import decrypt, encrypt
from .database import get_db
from .deployer import platform_gateway_node
from .models import (
    Deployment,
    DeploymentPortReservation,
    DeploymentSettings,
    DeployStatus,
    Node,
    OpenApiDeploymentJob,
    Project,
    ProjectReplica,
    Role,
    User,
)
from .proxy import get_proxy_config, proxy_with_auth, redact_proxy
from .deployment.settings import get_deployment_settings
from .schemas import NodeIn, NodeOut, NodeTest, NodeUpdate
from .ssh import SSHNode, test_node


router = APIRouter()


def require_reachable_node(node: Node, db: Session) -> None:
    """Fail before a deployment is created when its target cannot be reached."""
    timeout = get_deployment_settings(db).connection_timeout_seconds
    try:
        with SSHNode(node, connect_timeout=timeout) as ssh:
            code, output = ssh.run("printf yunzhou-ready", timeout=timeout)
            if code or "yunzhou-ready" not in output:
                raise RuntimeError(output or "SSH 检测未返回结果")
    except Exception as exc:
        raise HTTPException(502, f"目标服务器无法连接，未创建部署任务：{str(exc)[:300]}") from exc


def apply_node_docker_proxy(node: Node, db: Session, enabled: bool, restart: bool = True) -> None:
    """Apply the shared application proxy to one node's Docker daemon."""
    config = get_proxy_config(db)
    if enabled and (not config or not config.enabled):
        raise RuntimeError("请先在系统设置中启用应用网络代理")
    password = decrypt(config.proxy_password_encrypted) if config and config.proxy_password_encrypted else ""
    http_proxy = proxy_with_auth(config.http_proxy if config else "", config.proxy_username if config else "", password or "")
    https_proxy = proxy_with_auth((config.https_proxy or config.http_proxy) if config else "", config.proxy_username if config else "", password or "")
    if enabled and not (http_proxy or https_proxy):
        raise RuntimeError("系统代理地址为空")
    base_no_proxy = ["localhost", "127.0.0.1", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    configured = [value.strip() for value in ((config.no_proxy if config else "") or "").split(",") if value.strip()]
    no_proxy = ",".join(dict.fromkeys(base_no_proxy + configured + [node.host, node.public_address or ""]))

    def systemd_value(value: str) -> str:
        return value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")

    gateway = platform_gateway_node(db)
    restart_is_self_managed = bool(gateway and gateway.id == node.id)
    with SSHNode(node) as ssh:
        if enabled:
            content = (
                "[Service]\n"
                f'Environment="HTTP_PROXY={systemd_value(http_proxy or https_proxy)}"\n'
                f'Environment="HTTPS_PROXY={systemd_value(https_proxy or http_proxy)}"\n'
                f'Environment="NO_PROXY={systemd_value(no_proxy)}"\n'
            )
            prepare = (
                "install -d -m 0755 /etc/systemd/system/docker.service.d && "
                f"printf %s {shlex.quote(content)} > /etc/systemd/system/docker.service.d/yunzhou-proxy.conf && "
                "systemctl daemon-reload"
            )
        else:
            prepare = "rm -f /etc/systemd/system/docker.service.d/yunzhou-proxy.conf && systemctl daemon-reload"
        if not restart:
            code, output = ssh.run(prepare, timeout=20)
            if code:
                raise RuntimeError((output or "Docker 代理配置文件更新失败")[-600:])
            node.docker_proxy_status = "pending"
            node.docker_proxy_error = None
            return
        if restart_is_self_managed:
            command = prepare + " && nohup setsid sh -c 'sleep 6; systemctl restart docker' >/tmp/yunzhou-docker-restart.log 2>&1 </dev/null &"
            code, output = ssh.run(command, timeout=15)
        else:
            command = prepare + " && timeout 90 systemctl restart docker && systemctl is-active docker"
            code, output = ssh.run(command, timeout=110)
        if code or (not restart_is_self_managed and output.strip().splitlines()[-1:] != ["active"]):
            raise RuntimeError((output or "Docker 服务重启失败")[-600:])
    node.docker_proxy_status = "active" if enabled else "disabled"
    node.docker_proxy_error = None


@router.get("/api/nodes", response_model=list[NodeOut])
def list_nodes(db: Session = Depends(get_db), _: User = Depends(current_user)):
    default_id = (db.get(DeploymentSettings, "default") or DeploymentSettings()).default_node_id
    nodes = db.scalars(select(Node).order_by(Node.created_at)).all()
    for node in nodes:
        node.is_default = node.id == default_id
    return nodes


@router.post("/api/nodes/{item_id}/default", response_model=NodeOut)
def set_default_node(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    item = db.get(Node, item_id)
    if not item:
        raise HTTPException(404, "节点不存在")
    if not item.enabled:
        raise HTTPException(409, "停用的服务器不能设为默认发布服务器")
    settings = db.get(DeploymentSettings, "default")
    if not settings:
        settings = DeploymentSettings(id="default")
        db.add(settings)
    settings.default_node_id = item.id
    audit(db, user, "set_default_node", "node", item.id, item.name)
    db.commit()
    db.refresh(item)
    item.is_default = True
    return item


@router.get("/api/nodes/resources")
def node_resources(db: Session = Depends(get_db), _: User = Depends(current_user)):
    """Small real-time host snapshot for the node cards."""
    nodes = db.scalars(select(Node).order_by(Node.created_at)).all()
    connect_timeout = get_deployment_settings(db).connection_timeout_seconds

    def collect(node: Node):
        try:
            # Resource refresh must never leave the console waiting on an
            # unreachable historical node longer than the configured limit.
            with SSHNode(node, connect_timeout=connect_timeout) as ssh:
                command = (
                    "printf '__MEM__\\n'; cat /proc/meminfo; "
                    "printf '__CPU__\\n'; LC_ALL=C top -bn1 2>/dev/null; "
                    "printf '__DISK__\\n'; df -Pk / | tail -1; "
                    "printf '__COUNT__\\n'; docker ps -q 2>/dev/null | wc -l; docker ps -aq 2>/dev/null | wc -l; "
                    "printf '__LOAD__\\n'; cat /proc/loadavg; grep -c '^processor' /proc/cpuinfo; "
                    "printf '__IPS__\\n'; hostname -I 2>/dev/null || hostname -i"
                )
                code, output = ssh.run(command, timeout=12)
            if code:
                raise RuntimeError(output.strip() or "读取资源失败")
            parts = re.split(r"__(MEM|CPU|DISK|COUNT|LOAD|IPS)__\r?\n", output)
            values = {parts[index]: parts[index + 1] for index in range(1, len(parts) - 1, 2)}
            mem_output, cpu_output = values.get("MEM", ""), values.get("CPU", "")
            disk_output, count_output = values.get("DISK", ""), values.get("COUNT", "")
            load_output, host_ips_output = values.get("LOAD", ""), values.get("IPS", "")
            mem_values = {line.split(":", 1)[0]: int(line.split()[1]) * 1024 for line in mem_output.splitlines() if ":" in line and len(line.split()) > 1 and line.split()[1].isdigit()}
            mem_total = mem_values.get("MemTotal", 0)
            mem_used = max(0, mem_total - mem_values.get("MemAvailable", mem_values.get("MemFree", 0)))
            disk_parts = disk_output.split()
            disk_total, disk_used = (int(float(disk_parts[1]) * 1024), int(float(disk_parts[2]) * 1024)) if len(disk_parts) >= 3 else (0, 0)
            counts = [int(value.strip()) for value in count_output.splitlines() if value.strip().isdigit()]
            loads = [value.strip() for value in load_output.splitlines() if value.strip()]
            idle_match = re.search(r"([0-9.]+)\s*id", cpu_output)
            cpu_percent = round(100 - float(idle_match.group(1))) if idle_match else 0
            return node.id, {
                "online": True, "cpu_percent": cpu_percent, "cores": int(loads[1]) if len(loads) > 1 else 0,
                "load": loads[0].split()[0] if loads else "0", "memory_used": mem_used, "memory_total": mem_total,
                "memory_percent": round(mem_used * 100 / mem_total) if mem_total else 0,
                "disk_used": disk_used, "disk_total": disk_total,
                "disk_percent": round(disk_used * 100 / disk_total) if disk_total else 0,
                "containers": counts[0] if counts else 0, "containers_total": counts[1] if len(counts) > 1 else 0,
                "host_ips": [value for value in host_ips_output.split() if re.fullmatch(r"\d+(?:\.\d+){3}", value)],
            }
        except Exception as exc:
            return node.id, {"online": False, "error": str(exc)}

    result: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(nodes)))) as executor:
        futures = [executor.submit(collect, node) for node in nodes]
        for future in as_completed(futures):
            node_id, snapshot = future.result()
            result[node_id] = snapshot
    return result


@router.post("/api/nodes", response_model=NodeOut)
def create_node(body: NodeIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    if not body.secret:
        raise HTTPException(400, "添加节点需要 SSH 密码或私钥；平台不会默认获取或保存宿主机权限")
    item = Node(**body.model_dump(exclude={"secret", "public_address"}), secret_encrypted=encrypt(body.secret), public_address=body.public_address or body.host)
    db.add(item)
    db.flush()
    try:
        test_node(item)
        if item.docker_proxy_enabled:
            apply_node_docker_proxy(item, db, True)
        item.last_status, item.last_error = "online", None
    except Exception as exc:
        item.last_status, item.last_error = "error", str(exc)
    audit(db, user, "create_node", "node", item.id, item.name)
    db.commit()
    db.refresh(item)
    return item


@router.post("/api/nodes/{item_id}/test")
def check_node(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item = db.get(Node, item_id)
    if not item:
        raise HTTPException(404, "节点不存在")
    try:
        result = test_node(item)
        item.last_status, item.last_error = "online", None
    except Exception as exc:
        item.last_status, item.last_error = "error", str(exc)
        result = {"detail": str(exc)}
    audit(db, user, "test_node", "node", item.id, item.last_status)
    db.commit()
    return {"status": item.last_status, **result}


@router.get("/api/nodes/{item_id}/docker-proxy-status")
def node_docker_proxy_status(item_id: str, db: Session = Depends(get_db), _: User = Depends(require(Role.admin))):
    item = db.get(Node, item_id)
    if not item:
        raise HTTPException(404, "节点不存在")
    try:
        with SSHNode(item) as ssh:
            code, output = ssh.run(
                "printf '__FILE__'; test -f /etc/systemd/system/docker.service.d/yunzhou-proxy.conf && echo 1 || echo 0; "
                "printf '__ENV__'; systemctl show docker --property=Environment --no-pager",
                timeout=15,
            )
            if code:
                raise RuntimeError(output or "无法读取 Docker 服务环境")
        configured = "__FILE__1" in output
        environment = output.split("__ENV__", 1)[-1].strip()
        if environment.startswith("Environment="):
            environment = environment.split("=", 1)[1]
        http_match = re.search(r"(?:^|\s)HTTP_PROXY=([^\s]+)", environment)
        https_match = re.search(r"(?:^|\s)HTTPS_PROXY=([^\s]+)", environment)
        no_proxy_match = re.search(r'(?:^|\s)NO_PROXY=(?:"([^"]+)"|([^\s]+))', environment)
        active_no_proxy = (no_proxy_match.group(1) or no_proxy_match.group(2) or "") if no_proxy_match else ""
        required_no_proxy = ["registry", "yunzhou.hub", "yunzhou.hub:5000"]
        missing_no_proxy = [value for value in required_no_proxy if value not in active_no_proxy.split(",")]
        active = bool(http_match or https_match)
        item.docker_proxy_enabled = active
        item.docker_proxy_status = "active" if active else "disabled"
        item.docker_proxy_error = None
        db.commit()
        return {
            "active": active, "configured": configured,
            "pending_restart": configured != active or bool(active and missing_no_proxy),
            "http_proxy": redact_proxy(http_match.group(1) if http_match else ""),
            "https_proxy": redact_proxy(https_match.group(1) if https_match else ""),
            "source": "/etc/systemd/system/docker.service.d/yunzhou-proxy.conf",
            "missing_no_proxy": missing_no_proxy,
        }
    except Exception as exc:
        item.docker_proxy_status, item.docker_proxy_error = "error", str(exc)
        db.commit()
        raise HTTPException(502, f"读取 Docker 代理状态失败：{exc}") from exc


@router.post("/api/nodes/test-connection")
def test_node_config(body: NodeTest, db: Session = Depends(get_db), _: User = Depends(require(Role.admin))):
    existing = db.get(Node, body.node_id) if body.node_id else None
    secret_encrypted = encrypt(body.secret) if body.secret else (existing.secret_encrypted if existing else None)
    if not secret_encrypted:
        raise HTTPException(400, "请填写 SSH 密码或私钥")
    candidate = Node(
        name=body.name, host=body.host, port=body.port, username=body.username,
        auth_type=body.auth_type, secret_encrypted=secret_encrypted,
        public_address=body.public_address or body.host, work_dir=body.work_dir,
    )
    try:
        return {"ok": True, "message": "服务器连接成功", **test_node(candidate)}
    except Exception as exc:
        raise HTTPException(502, f"服务器连接失败：{exc}") from exc


@router.put("/api/nodes/{item_id}/docker-proxy-config")
def stage_node_docker_proxy_config(item_id: str, body: dict, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    item = db.get(Node, item_id)
    if not item:
        raise HTTPException(404, "节点不存在")
    enabled = bool(body.get("enabled"))
    try:
        apply_node_docker_proxy(item, db, enabled, restart=False)
    except Exception as exc:
        raise HTTPException(502, f"更新 Docker 代理配置文件失败：{exc}") from exc
    audit(db, user, "stage_node_docker_proxy", "node", item.id, "enable" if enabled else "disable")
    db.commit()
    return {"ok": True, "configured": enabled, "pending_restart": enabled != item.docker_proxy_enabled}


@router.patch("/api/nodes/{item_id}", response_model=NodeOut)
def update_node(item_id: str, body: NodeUpdate, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    item = db.get(Node, item_id)
    if not item:
        raise HTTPException(404, "节点不存在")
    proxy_changed = body.docker_proxy_enabled != item.docker_proxy_enabled
    for key, value in body.model_dump(exclude={"secret"}).items():
        setattr(item, key, value)
    if body.secret:
        item.secret_encrypted = encrypt(body.secret)
    try:
        test_node(item)
        item.last_status, item.last_error = "online", None
        if proxy_changed:
            try:
                apply_node_docker_proxy(item, db, body.docker_proxy_enabled)
            except Exception as exc:
                item.docker_proxy_status, item.docker_proxy_error = "error", str(exc)
    except Exception as exc:
        item.last_status, item.last_error = "error", str(exc)
    audit(db, user, "update_node", "node", item.id, item.name)
    db.commit()
    db.refresh(item)
    return item


@router.delete("/api/nodes/{item_id}")
def delete_node(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    item = db.get(Node, item_id)
    if not item:
        raise HTTPException(404, "节点不存在")
    settings = db.get(DeploymentSettings, "default")
    if settings and settings.default_node_id == item.id:
        has_alternative = db.scalar(select(Node.id).where(Node.id != item.id).limit(1))
        if has_alternative:
            raise HTTPException(409, "请先将另一台服务器设为默认发布服务器，再删除当前节点")
        settings.default_node_id = None
    active = db.scalars(select(Deployment).where(
        Deployment.node_id == item.id,
        Deployment.status.in_((DeployStatus.queued, DeployStatus.running, DeployStatus.success)),
    )).all()
    if active:
        names = sorted({(db.get(Project, deployment.project_id).name if db.get(Project, deployment.project_id) else deployment.project_id) for deployment in active})
        raise HTTPException(409, "该节点仍有运行中的项目，请先停止后再删除：" + "、".join(names[:8]))
    stopped_records = db.scalars(select(Deployment).where(Deployment.node_id == item.id)).all()
    if stopped_records:
        raise HTTPException(
            409,
            f"该节点保留 {len(stopped_records)} 条发布记录。为保留项目历史，存在发布记录的节点不允许删除。",
        )
    open_api_job_count = db.scalar(select(func.count()).select_from(OpenApiDeploymentJob).where(OpenApiDeploymentJob.node_id == item.id)) or 0
    replica_count = db.scalar(select(func.count()).select_from(ProjectReplica).where(ProjectReplica.node_id == item.id)) or 0
    reservation_count = db.scalar(select(func.count()).select_from(DeploymentPortReservation).where(DeploymentPortReservation.node_id == item.id)) or 0
    # Delete through SQL, rather than deleting ORM objects one by one.  Node has
    # a bidirectional Deployment relationship, and SQLAlchemy otherwise tries to
    # null ``deployments.node_id`` while removing the node (that column is NOT
    # NULL).  Older databases may not have the newer foreign-key cascades, so
    # clear every deployment-owned runtime record explicitly before the node.
    db.execute(delete(OpenApiDeploymentJob).where(OpenApiDeploymentJob.node_id == item.id))
    db.execute(delete(ProjectReplica).where(ProjectReplica.node_id == item.id))
    db.execute(delete(DeploymentPortReservation).where(DeploymentPortReservation.node_id == item.id))
    db.execute(delete(Deployment).where(Deployment.node_id == item.id))
    db.execute(delete(Node).where(Node.id == item.id))
    audit(
        db,
        user,
        "delete_node",
        "node",
        item_id,
        f"已清理 {len(stopped_records)} 条已停止发布记录、{replica_count} 个应用实例、{reservation_count} 个端口占用、{open_api_job_count} 条开放接口任务记录",
    )
    db.commit()
    return {"ok": True}


@router.get("/api/nodes/{item_id}/delete-preview")
def node_delete_preview(item_id: str, db: Session = Depends(get_db), _: User = Depends(require(Role.admin))):
    item = db.get(Node, item_id)
    if not item:
        raise HTTPException(404, "节点不存在")
    records = db.scalars(select(Deployment).where(Deployment.node_id == item.id).order_by(Deployment.created_at.desc())).all()
    active_statuses = {DeployStatus.queued, DeployStatus.running, DeployStatus.success}
    active = []
    for deployment in records:
        if deployment.status not in active_statuses:
            continue
        project = db.get(Project, deployment.project_id)
        active.append({
            "project_id": deployment.project_id,
            "project_name": project.name if project else "已删除项目",
            "status": deployment.status.value,
            "release": deployment.release,
        })
    block_reason = "active" if active else ("history" if records else "")
    return {
        "node_id": item.id,
        "can_delete": not block_reason,
        "block_reason": block_reason,
        "active_projects": active,
        "stopped_record_count": len(records) - len(active),
    }
