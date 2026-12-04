import io
import os
import posixpath
import shlex
import socket
import tarfile
import tempfile
import time
from pathlib import Path

import paramiko

from .config import decrypt
from .models import AuthType, Node


class SSHNode:
    def __init__(self, node: Node, connect_timeout: int = 15):
        self.node = node
        self.connect_timeout = connect_timeout
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    def __enter__(self):
        kwargs = dict(
            hostname=self.node.host,
            port=self.node.port,
            username=self.node.username,
            timeout=self.connect_timeout,
            banner_timeout=self.connect_timeout,
            auth_timeout=self.connect_timeout,
        )
        secret = decrypt(self.node.secret_encrypted)
        if self.node.auth_type == AuthType.password:
            kwargs["password"] = secret
        else:
            if not secret:
                raise RuntimeError("节点未配置 SSH 私钥")
            kwargs["pkey"] = paramiko.RSAKey.from_private_key(io.StringIO(secret))
        self.client.connect(**kwargs)
        return self

    def __exit__(self, *_):
        self.client.close()

    def run(self, command: str, timeout: int = 1800, stream=None) -> tuple[int, str]:
        _, stdout, stderr = self.client.exec_command(command, timeout=timeout, get_pty=True)
        if stream is None:
            # Short commands can finish before the polling loop observes their
            # buffered output. Blocking reads reliably drain both streams.
            output = stdout.read().decode(errors="replace")
            error = stderr.read().decode(errors="replace")
            return stdout.channel.recv_exit_status(), output + error
        parts: list[str] = []
        while True:
            if stdout.channel.recv_ready():
                chunk = stdout.channel.recv(4096).decode(errors="replace")
                parts.append(chunk)
                stream(chunk)
            if stdout.channel.recv_stderr_ready():
                chunk = stdout.channel.recv_stderr(4096).decode(errors="replace")
                parts.append(chunk)
                stream(chunk)
            if stdout.channel.exit_status_ready() and not stdout.channel.recv_ready() and not stdout.channel.recv_stderr_ready():
                break
            time.sleep(0.02)
        tail = stdout.read().decode(errors="replace")
        if tail:
            parts.append(tail)
            stream(tail)
        err = stderr.read().decode(errors="replace")
        if err:
            parts.append(err)
            stream(err)
        return stdout.channel.recv_exit_status(), "".join(parts)

    def upload_tree(self, source: str, target: str) -> None:
        src = Path(source)
        if not src.exists():
            raise RuntimeError("上传源码不存在")
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tmp:
            tmp_name = tmp.name
        try:
            with tarfile.open(tmp_name, "w:gz") as tar:
                for path in src.rglob("*"):
                    if ".git" in path.parts or "node_modules" in path.parts:
                        continue
                    tar.add(path, arcname=path.relative_to(src))
            remote_tar = f"/tmp/yunzhou-{os.getpid()}.tar.gz"
            sftp = self.client.open_sftp()
            sftp.put(tmp_name, remote_tar)
            sftp.close()
            cmd = f"mkdir -p {shlex.quote(target)} && tar -xzf {shlex.quote(remote_tar)} -C {shlex.quote(target)} && rm -f {shlex.quote(remote_tar)}"
            code, out = self.run(cmd)
            if code:
                raise RuntimeError(out)
        finally:
            Path(tmp_name).unlink(missing_ok=True)

    def upload_file(self, source: str, target: str) -> None:
        sftp = self.client.open_sftp()
        try:
            sftp.put(source, target)
        finally:
            sftp.close()

    def download_file(self, source: str, target: str) -> None:
        sftp = self.client.open_sftp()
        try:
            sftp.get(source, target)
        finally:
            sftp.close()


def test_node(node: Node) -> dict:
    started = socket.gethostbyname(node.host)
    with SSHNode(node) as ssh:
        code, out = ssh.run("docker --version && docker compose version && uname -srm", timeout=30)
        if code:
            raise RuntimeError(
                "未检测到可用的 Docker 与 Docker Compose；请先在该服务器安装并启动 Docker 后重新测试。"
                + (f" 原始输出：{out[-500:]}" if out else "")
            )
    return {"resolved_ip": started, "detail": out.strip()}

