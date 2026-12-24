"""Narrow compatibility handling for generated Node SQLite runtimes."""

from pathlib import Path
import re


def prepare_generated_sqlite_runtime(root: str, build_file: str) -> tuple[str, str] | None:
    """Adapt a simple generated Node SQLite image in the release copy only.

    Return the declared data path only when it can be fixed and mounted
    unambiguously. User-supplied Dockerfiles and more complex applications
    are deliberately left alone.
    """
    if build_file != ".yunzhou.ai.Dockerfile":
        return None
    root_path = Path(root)
    server = root_path / "server.mjs"
    dockerfile = root_path / build_file
    if not server.is_file() or not dockerfile.is_file():
        return None
    code = server.read_text(encoding="utf-8")
    docker = dockerfile.read_text(encoding="utf-8")
    if not all(term in code for term in ("node:sqlite", "DatabaseSync", "process.env.APP_DATA")):
        return None
    database = re.search(r"path\.join\(\s*DATA_DIR\s*,\s*['\"]([A-Za-z0-9._-]+\.sqlite)['\"]\s*\)", code)
    if not database:
        return None
    if not re.search(r"(?m)^\s*ENV\s+APP_DATA=/data\s*$", docker):
        raise RuntimeError("SQLite 数据目录未明确映射到 /data，已停止以避免创建空数据库")
    if not re.search(r'(?m)^\s*VOLUME\s+\[\s*["\']/data["\']\s*\]\s*$', docker):
        raise RuntimeError("SQLite 数据卷配置不明确，已停止以保护数据库")
    # Alpine's musl/SQLite combination can fail under old Docker seccomp;
    # use Debian for this simple generated image rather than disabling seccomp.
    if re.search(r"(?im)^\s*RUN\s+.*\bapk\b", docker):
        raise RuntimeError("SQLite 镜像依赖 Alpine 专用组件，无法安全切换兼容镜像")
    docker, count = re.subn(r"(?im)^(\s*FROM\s+node:)(\d+)-alpine\s*$", r"\1\2-bookworm-slim", docker)
    if count != 1 and not re.search(r"(?im)^\s*FROM\s+node:\d+-bookworm-slim\s*$", docker):
        raise RuntimeError("SQLite 运行镜像无法安全确认，已停止以保护数据库")
    host = re.search(r"(?m)^(\s*const\s+HOST\s*=\s*)(['\"])127\.0\.0\.1\2\s*;", code)
    listens = re.search(r"\bserver\.listen\s*\(\s*PORT\s*,\s*HOST\b", code)
    if not listens:
        raise RuntimeError("SQLite 服务监听地址无法确认，已停止以避免错误发布")
    if host:
        code = code[:host.start()] + host.group(1) + "(process.env.HOST || '0.0.0.0');" + code[host.end():]
        server.write_text(code, encoding="utf-8")
    elif not re.search(r"(?m)^\s*const\s+HOST\s*=.*['\"]0\.0\.0\.0['\"]", code):
        raise RuntimeError("SQLite 服务监听地址无法确认，已停止以避免错误发布")
    dockerfile.write_text(docker, encoding="utf-8")
    return "/data", database.group(1)


def choose_sqlite_volume(project_id: str, data_path: str, previous: dict | None) -> tuple[str, bool]:
    """Reuse a known old volume; refuse unsafe migrations from unknown state."""
    if previous:
        for mount in previous.get("mounts") or []:
            if mount.get("Destination") != data_path:
                continue
            if mount.get("Type") != "volume" or not mount.get("Name") or not mount.get("RW"):
                raise RuntimeError("旧版本的数据目录不是可复用的 Docker 卷，请先确认数据迁移方式")
            return str(mount["Name"]), True
        # An older application without an explicit mount may still hold data
        # inside its writable layer or /tmp. Only a known static Nginx runtime
        # with no SQLite file at either relevant path is safe to replace.
        if not previous.get("static_nginx") or previous.get("has_database"):
            raise RuntimeError("旧版本没有可复用的数据卷；请先确认并迁移原 SQLite 数据，平台不会创建空库覆盖")
    return "yunzhou-sqlite-" + project_id.replace("-", ""), False
