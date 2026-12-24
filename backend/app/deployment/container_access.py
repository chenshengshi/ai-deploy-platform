"""Authenticated container logs, files, downloads, uploads, and terminal access."""

from __future__ import annotations

import re
import shlex
import asyncio
import shutil
import tempfile
import threading
import uuid
from pathlib import Path, PurePosixPath

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import SESSION_COOKIE_NAME, current_user, require, user_from_token
from ..database import SessionLocal, get_db
from ..deployer import deployment_compose_project_name
from ..models import DeployStatus, Deployment, DeploymentSettings, Node, Project, ProjectAccess, ProjectReplica, Role, User
from jose import JWTError
from ..ssh import SSHNode

router = APIRouter()
_container_browser_clients: dict[str, SSHNode] = {}
_container_browser_locks: dict[str, threading.Lock] = {}
_container_browser_guard = threading.Lock()


def _user_can_access_deployment(db: Session, user: User, deployment_id: str) -> bool:
    if user.role == Role.admin:
        return True
    return bool(db.scalar(select(Deployment.id).join(Project, Project.id == Deployment.project_id).where(
        Deployment.id == deployment_id,
        (Project.owner_id == user.id) | Project.id.in_(select(ProjectAccess.project_id).where(ProjectAccess.user_id == user.id)),
    )))


@router.websocket("/api/deployments/{item_id}/containers/{container_name}/terminal/ws")
async def container_terminal_websocket(websocket: WebSocket, item_id: str, container_name: str):
    """Keep one SSH/docker-exec shell alive for responsive terminal input."""
    protocols = [value.strip() for value in (websocket.headers.get("sec-websocket-protocol") or "").split(",")]
    token_value = next((value.removeprefix("bearer.") for value in protocols if value.startswith("bearer.")), "")
    db, user, channel = SessionLocal(), None, None
    try:
        try:
            user = user_from_token(token_value or websocket.cookies.get(SESSION_COOKIE_NAME, ""), db)
        except (HTTPException, JWTError, TypeError):
            user = None
        if not user or not user.active or user.role not in {Role.admin, Role.deployer}:
            await websocket.close(code=4401)
            return
        if not _user_can_access_deployment(db, user, item_id):
            await websocket.close(code=4404)
            return
        item, node = _container_access(item_id, container_name, db)
        cwd = _container_path(websocket.query_params.get("cwd") or "/")
        await websocket.accept(subprotocol="yunzhou-terminal")
        with SSHNode(node) as ssh:
            transport = ssh.client.get_transport()
            if not transport:
                raise RuntimeError("SSH 会话不可用")
            channel = transport.open_session(timeout=15)
            channel.get_pty(term="xterm-256color", width=160, height=40)
            channel.exec_command(f"docker exec -it {shlex.quote(container_name)} sh -lc " + shlex.quote(f"cd {shlex.quote(cwd)} 2>/dev/null || cd /; exec sh -i"))
            await websocket.send_text("\r\n[终端已连接]\r\n")
            while not channel.exit_status_ready():
                while channel.recv_ready():
                    await websocket.send_text(channel.recv(8192).decode(errors="replace"))
                try:
                    message = await asyncio.wait_for(websocket.receive_text(), timeout=0.03)
                    if len(message) > 16_384 or "\x00" in message:
                        await websocket.send_text("\r\n[输入被拒绝]\r\n")
                    else:
                        channel.send(message)
                except asyncio.TimeoutError:
                    pass
                await asyncio.sleep(0.01)
        audit(db, user, "container_terminal_session", "deployment", item.id, f"container={container_name}")
        db.commit()
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        try:
            await websocket.send_text(f"\r\n[终端连接失败] {exc}\r\n")
        except Exception:
            pass
    finally:
        if channel is not None:
            channel.close()
        db.close()

@router.get("/api/deployments/{item_id}/containers/{container_name}/logs")
def container_logs(item_id: str, container_name: str, since: str | None = None, db: Session = Depends(get_db), _: User = Depends(current_user)):
    _, node = _container_access(item_id, container_name, db)
    since_option = f" --since {shlex.quote(since[:64])}" if since else ""
    code, output = _container_browser_run(node, f"docker logs --tail 300{since_option} {shlex.quote(container_name)} 2>&1", timeout=30)
    if code:
        raise HTTPException(502, output)
    return {"container": container_name, "logs": output}


def _container_access(item_id: str, container_name: str, db: Session) -> tuple[Deployment, Node]:
    item = db.get(Deployment, item_id)
    if not item:
        raise HTTPException(404, "部署不存在")
    project = db.get(Project, item.project_id)
    if not project:
        raise HTTPException(404, "项目不存在")
    latest_success = db.scalar(select(Deployment).where(
        Deployment.project_id == item.project_id,
        Deployment.status == DeployStatus.success,
    ).order_by(desc(Deployment.created_at)).limit(1))
    owns_live_runtime = (
        item.status == DeployStatus.running
        or (item.status == DeployStatus.success and latest_success is not None and latest_success.id == item.id)
    )
    if not owns_live_runtime:
        raise HTTPException(409, "历史发布记录不能操作当前运行容器")
    replica_names = set(db.scalars(select(ProjectReplica.container_name).where(ProjectReplica.deployment_id == item.id)).all())
    # Compose container names use the release-scoped project name generated by
    # the deployer (for example yunzhou-project-...-api-1), not the short
    # historical ``yz-{slug}-`` prefix.  Accept only the exact current
    # deployment namespace so another project's container can never be opened.
    runtime_policy = db.get(DeploymentSettings, "default")
    runtime_namespace = (runtime_policy.registry_namespace if runtime_policy else "yunzhou") or "yunzhou"
    safe_namespace = re.sub(r"[^a-z0-9-]", "-", str(runtime_namespace).lower()).strip("-") or "yunzhou"
    compose_prefixes = {
        f"{deployment_compose_project_name(item, project)}-",
        f"{safe_namespace}-{project.slug}-data-",
        f"yz-{project.slug}-",
    }
    allowed = (
        container_name == (item.container_name or "")
        or container_name in replica_names
        or any(container_name.startswith(prefix) for prefix in compose_prefixes)
    )
    if not allowed:
        raise HTTPException(404, "容器不存在或已停止")
    node = db.get(Node, item.node_id)
    if not node:
        raise HTTPException(404, "服务器节点不存在")
    return item, node


def _container_path(value: str | None) -> str:
    raw = str(value or "/").strip() or "/"
    path = PurePosixPath(raw if raw.startswith("/") else "/" + raw)
    if ".." in path.parts or "\x00" in raw:
        raise HTTPException(400, "容器路径不合法")
    return str(path)


def _container_workspace_path(node: Node, container_name: str) -> str:
    """Return the container's declared application directory when available.

    Docker's Config.WorkingDir is the only portable, image-authoritative hint
    for where an application is installed.  It is empty for images that do not
    declare WORKDIR, and it can become stale for a malformed image, therefore
    validate it in the running container and fall back to the root directory.
    """
    command = (
        f"docker inspect --format {shlex.quote('{{.Config.WorkingDir}}')} "
        f"{shlex.quote(container_name)} 2>/dev/null"
    )
    code, output = _container_browser_run(node, command, timeout=15)
    configured = _container_path(output.strip() if code == 0 and output.strip() else "/")
    # A production multi-stage image, notably nginx, often has no WORKDIR.
    # These are conventional application/build output directories.  They are
    # tried only after the image's explicit configuration and only when they
    # truly exist in the running container.
    candidates = [configured] if configured != "/" else []
    candidates.extend((
        "/app",
        "/workspace",
        "/usr/src/app",
        "/usr/share/nginx/html",
        "/var/www/html",
        "/opt/app",
        "/srv/app",
    ))
    for candidate in dict.fromkeys(candidates):
        exists, _ = _container_browser_run(
            node,
            f"docker exec {shlex.quote(container_name)} test -d {shlex.quote(candidate)}",
            timeout=15,
        )
        if exists == 0:
            return candidate
    return "/"


def _container_browser_run(node: Node, command: str, timeout: int = 30) -> tuple[int, str]:
    """Reuse one SSH transport per node for responsive directory browsing."""
    key = str(node.id)
    with _container_browser_guard:
        lock = _container_browser_locks.setdefault(key, threading.Lock())
    with lock:
        ssh = _container_browser_clients.get(key)
        transport = ssh.client.get_transport() if ssh else None
        if not transport or not transport.is_active():
            if ssh:
                ssh.client.close()
            ssh = SSHNode(node)
            ssh.__enter__()
            transport = ssh.client.get_transport()
            if transport:
                transport.set_keepalive(30)
            _container_browser_clients[key] = ssh
        try:
            return ssh.run(command, timeout=timeout)
        except Exception:
            ssh.client.close()
            _container_browser_clients.pop(key, None)
            ssh = SSHNode(node)
            ssh.__enter__()
            transport = ssh.client.get_transport()
            if transport:
                transport.set_keepalive(30)
            _container_browser_clients[key] = ssh
            return ssh.run(command, timeout=timeout)


@router.get("/api/deployments/{item_id}/containers/{container_name}/files")
def container_files(item_id: str, container_name: str, path: str = "/", db: Session = Depends(get_db), _: User = Depends(require(Role.admin, Role.deployer))):
    _, node = _container_access(item_id, container_name, db)
    target = _container_path(path)
    # Keep this compatible with BusyBox/Alpine containers: only POSIX shell,
    # find and stat are used, with one entry per line and a bounded result.
    script = (
        "p=$1; [ -e \"$p\" ] || exit 41; [ -d \"$p\" ] || exit 42; command -v find >/dev/null 2>&1 || exit 43; "
        "find \"$p\" -mindepth 1 -maxdepth 1 -print 2>/dev/null | head -200 | "
        "while IFS= read -r f; do "
        "if [ -d \"$f\" ]; then t=d; s=0; else t=f; s=$(stat -c %s \"$f\" 2>/dev/null || echo 0); fi; "
        "m=$(stat -c %Y \"$f\" 2>/dev/null || echo 0); "
        "o=$(stat -c %U \"$f\" 2>/dev/null || stat -c %u \"$f\" 2>/dev/null || echo -); "
        "printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"$t\" \"$s\" \"$m\" \"$o\" \"$f\"; done"
    )
    command = (
        f"docker exec {shlex.quote(container_name)} sh -lc "
        f"{shlex.quote(script)} sh {shlex.quote(target)}"
    )
    code, output = _container_browser_run(node, command, timeout=30)
    if code:
        if code == 41:
            raise HTTPException(404, f"目录不存在：{target}")
        if code == 42:
            raise HTTPException(400, f"不是目录，不能进入：{target}")
        if code == 43:
            raise HTTPException(409, "当前容器缺少 find 命令，无法浏览目录")
        raise HTTPException(502, "目录读取失败，当前容器可能没有可用的 shell")
    entries = []
    for line in output.splitlines():
        parts = line.split("\t", 4)
        if len(parts) != 5:
            continue
        kind, size, modified, owner, full_path = parts
        name = PurePosixPath(full_path).name
        entries.append({
            "name": name, "path": full_path, "type": "directory" if kind == "d" else "file",
            "size": int(size) if size.isdigit() else 0,
            "modified": int(modified) if modified.isdigit() else 0,
            "owner": owner or "-",
        })
    entries.sort(key=lambda row: (row["type"] != "directory", row["name"].lower()))
    return {"container": container_name, "path": target, "entries": entries, "truncated": len(entries) >= 200}


@router.get("/api/deployments/{item_id}/containers/{container_name}/workspace")
def container_workspace(item_id: str, container_name: str, db: Session = Depends(get_db), _: User = Depends(require(Role.admin, Role.deployer))):
    """Resolve the default interactive directory for a running container."""
    _, node = _container_access(item_id, container_name, db)
    return {"container": container_name, "path": _container_workspace_path(node, container_name)}


@router.get("/api/deployments/{item_id}/containers/{container_name}/files/download")
def download_container_file(item_id: str, container_name: str, background_tasks: BackgroundTasks, path: str, archive: bool = False, db: Session = Depends(get_db), _: User = Depends(require(Role.admin, Role.deployer))):
    _, node = _container_access(item_id, container_name, db)
    target = _container_path(path)
    token = uuid.uuid4().hex
    remote_copy = f"/tmp/yunzhou-download-{token}"
    remote_archive = f"/tmp/yunzhou-download-{token}.tar.gz"
    local_dir = Path(tempfile.mkdtemp(prefix="yunzhou-container-download-"))
    name = PurePosixPath(target).name or "root"
    with SSHNode(node) as ssh:
        code, output = ssh.run(
            f"rm -rf {shlex.quote(remote_copy)} {shlex.quote(remote_archive)}; "
            f"docker cp {shlex.quote(container_name + ':' + target)} {shlex.quote(remote_copy)}",
            timeout=120,
        )
        if code:
            shutil.rmtree(local_dir, ignore_errors=True)
            raise HTTPException(502, "容器文件复制失败：" + output[-500:])
        type_code, _ = ssh.run(f"test -d {shlex.quote(remote_copy)}")
        should_archive = type_code == 0 or archive
        if should_archive:
            code, output = ssh.run(
                f"tar -czf {shlex.quote(remote_archive)} -C {shlex.quote(str(PurePosixPath(remote_copy).parent))} {shlex.quote(PurePosixPath(remote_copy).name)}",
                timeout=120,
            )
        else:
            code, output = ssh.run(f"cp {shlex.quote(remote_copy)} {shlex.quote(remote_archive)}", timeout=120)
        if code:
            ssh.run(f"rm -rf {shlex.quote(remote_copy)} {shlex.quote(remote_archive)}")
            shutil.rmtree(local_dir, ignore_errors=True)
            raise HTTPException(502, "容器文件打包失败：" + output[-500:])
        filename = (name + ".tar.gz") if should_archive else name
        local_file = local_dir / filename
        ssh.download_file(remote_archive, str(local_file))
        ssh.run(f"rm -rf {shlex.quote(remote_copy)} {shlex.quote(remote_archive)}")
    background_tasks.add_task(shutil.rmtree, local_dir, True)
    return FileResponse(local_file, filename=filename, media_type="application/gzip" if filename.endswith(".tar.gz") else "application/octet-stream")


@router.post("/api/deployments/{item_id}/containers/{container_name}/files/upload")
async def upload_container_files(item_id: str, container_name: str, path: str = Form("/"), overwrite: bool = Form(False), files: list[UploadFile] = File(...), db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item, node = _container_access(item_id, container_name, db)
    target_dir = _container_path(path)
    if not files:
        raise HTTPException(400, "请选择要上传的文件")
    uploaded = []
    local_dir = Path(tempfile.mkdtemp(prefix="yunzhou-container-upload-"))
    try:
        with SSHNode(node) as ssh:
            code, _ = ssh.run(f"docker exec {shlex.quote(container_name)} test -d {shlex.quote(target_dir)}")
            if code:
                raise HTTPException(400, "目标目录不存在")
            for upload in files:
                name = PurePosixPath(str(upload.filename or "")).name
                if not name or name in {".", ".."}:
                    raise HTTPException(400, "文件名无效")
                target = str(PurePosixPath(target_dir) / name)
                exists_code, _ = ssh.run(f"docker exec {shlex.quote(container_name)} test -e {shlex.quote(target)}")
                if exists_code == 0 and not overwrite:
                    raise HTTPException(409, f"{name} 已存在，请确认覆盖")
                local_file = local_dir / name
                with local_file.open("wb") as handle:
                    shutil.copyfileobj(upload.file, handle)
                remote_file = f"/tmp/yunzhou-upload-{uuid.uuid4().hex}-{name}"
                ssh.upload_file(str(local_file), remote_file)
                code, output = ssh.run(
                    f"docker cp {shlex.quote(remote_file)} {shlex.quote(container_name + ':' + target)}; rm -f {shlex.quote(remote_file)}",
                    timeout=120,
                )
                if code:
                    raise HTTPException(502, f"{name} 上传失败：" + output[-300:])
                uploaded.append(name)
    finally:
        shutil.rmtree(local_dir, ignore_errors=True)
    audit(db, user, "container_file_upload", "deployment", item.id, f"container={container_name}; path={target_dir}; files={','.join(uploaded)[:500]}; overwrite={overwrite}")
    db.commit()
    return {"message": f"已上传 {len(uploaded)} 个文件", "files": uploaded, "path": target_dir}


@router.delete("/api/deployments/{item_id}/containers/{container_name}/files")
def delete_container_file(item_id: str, container_name: str, path: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item, node = _container_access(item_id, container_name, db)
    target = _container_path(path)
    if target == "/":
        raise HTTPException(400, "不能删除容器根目录")
    script = 'p=$1; [ -e "$p" ] || [ -L "$p" ] || exit 44; rm -rf -- "$p"'
    command = (
        f"docker exec {shlex.quote(container_name)} sh -lc "
        f"{shlex.quote(script)} sh {shlex.quote(target)}"
    )
    code, output = _container_browser_run(node, command, timeout=120)
    if code == 44:
        raise HTTPException(404, "文件或文件夹不存在")
    if code:
        raise HTTPException(502, "删除失败：" + output[-500:])
    audit(db, user, "container_file_delete", "deployment", item.id, f"container={container_name}; path={target}")
    db.commit()
    return {"message": f"已删除 {PurePosixPath(target).name}", "path": target}


@router.post("/api/deployments/{item_id}/containers/{container_name}/terminal")
def container_terminal(item_id: str, container_name: str, payload: dict, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item, node = _container_access(item_id, container_name, db)
    command = str(payload.get("command") or "").strip()
    cwd = _container_path(payload.get("cwd") or "/")
    if not command or len(command) > 2000 or "\x00" in command:
        raise HTTPException(400, "请输入有效命令（最多 2000 个字符）")
    # Minimal container images often lack the shell profile that defines ll.
    # Provide a shell-local fallback while respecting an existing command.
    terminal_script = (
        'cd "$1" 2>/dev/null || exit 42; '
        'if ! command -v ll >/dev/null 2>&1; then ll() { ls -al "$@"; }; fi; '
        'eval "$2"'
    )
    shell = (
        f"docker exec {shlex.quote(container_name)} sh -lc "
        f"{shlex.quote(terminal_script)} sh {shlex.quote(cwd)} {shlex.quote(command)}"
    )
    with SSHNode(node) as ssh:
        code, output = ssh.run(shell, timeout=60)
    audit_command = command[:300]
    audit_command = re.sub(r"(?i)(--?(?:password|passwd|token|secret|api[-_]?key)(?:=|\s+))\S+", r"\1<redacted>", audit_command)
    audit_command = re.sub(r"(?i)(\b[A-Z0-9_]*(?:PASSWORD|TOKEN|SECRET|API_KEY)\s*=)\S+", r"\1<redacted>", audit_command)
    audit_command = re.sub(r"(?i)(\b(?:mysql|mariadb)\b[^\n]*?\s-p)\S+", r"\1<redacted>", audit_command)
    audit_command = re.sub(r"(?i)(https?://[^:/\s]+:)[^@/\s]+@", r"\1<redacted>@", audit_command)
    audit(db, user, "container_terminal", "deployment", item.id, f"container={container_name}; cwd={cwd}; command={audit_command}")
    db.commit()
    return {"container": container_name, "cwd": cwd, "command": command, "exit_code": code, "output": output[-100_000:]}

