"""Per-user Git credential storage and connection verification."""

from __future__ import annotations

import os
import shlex
import subprocess
import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .audit import audit
from .auth import require
from .config import decrypt, encrypt
from .database import get_db
from .deployer import git_source_location
from .models import GitCredential, Project, Role, SourceType, User
from .proxy import get_proxy_config
from .schemas import CredentialIn, CredentialOut, GitConnectionTest


router = APIRouter()


def credential_for_user(db: Session, user: User, credential_id: str | None) -> GitCredential | None:
    if not credential_id:
        return None
    item = db.get(GitCredential, credential_id)
    if not item or (user.role != Role.admin and item.owner_id != user.id):
        raise HTTPException(404, "Git 凭据不存在或不属于当前用户")
    return item


def validate_project_credentials(db: Session, user: User, project: Project) -> None:
    if project.source_type != SourceType.git:
        return
    def credential_for_project(credential_id: str | None) -> None:
        if not credential_id:
            return
        item = db.get(GitCredential, credential_id)
        if not item:
            raise HTTPException(404, "项目绑定的 Git 凭据不存在")
        # An administrator may bind a centrally managed credential to a
        # project owned by another deployer.  That owner may then trigger
        # source pulls/releases for this project, but the credential remains
        # write-only and is never returned by any API.
        if user.role != Role.admin and item.owner_id != user.id and project.owner_id != user.id:
            raise HTTPException(404, "Git 凭据不存在或不属于当前用户")

    credential_for_project(project.git_credential_id)
    for repository in project.git_repositories:
        credential_for_project(repository.get("credential_id"))


@router.get("/api/credentials", response_model=list[CredentialOut])
def list_credentials(db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    query = select(GitCredential)
    if user.role != Role.admin:
        query = query.where(GitCredential.owner_id == user.id)
    items = db.scalars(query.order_by(GitCredential.created_at)).all()
    owner_ids = {item.owner_id for item in items if item.owner_id}
    owners = {item.id: item.username for item in db.scalars(select(User).where(User.id.in_(owner_ids))).all()} if owner_ids else {}
    return [{
        "id": item.id, "name": item.name, "owner_id": item.owner_id,
        "owner_username": owners.get(item.owner_id) if item.owner_id else "历史未归属",
        "auth_type": item.auth_type, "username": item.username, "created_at": item.created_at,
    } for item in items]


@router.post("/api/credentials", response_model=CredentialOut)
def create_credential(body: CredentialIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    if db.scalar(select(GitCredential.id).where(GitCredential.owner_id == user.id, GitCredential.name == body.name)):
        raise HTTPException(409, "你已创建同名 Git 凭据")
    item = GitCredential(name=body.name, owner_id=user.id, auth_type=body.auth_type, username=body.username, secret_encrypted=encrypt(body.secret))
    db.add(item)
    db.flush()
    audit(db, user, "create_credential", "credential", item.id, item.name)
    db.commit()
    db.refresh(item)
    return item


@router.delete("/api/credentials/{item_id}")
def delete_credential(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item = credential_for_user(db, user, item_id)
    referenced = db.scalar(select(func.count()).select_from(Project).where(Project.git_credential_id == item.id)) or 0
    referenced += sum(
        1 for project in db.scalars(select(Project).where(Project.git_repositories_json.contains(item.id))).all()
        if any(repository.get("credential_id") == item.id for repository in project.git_repositories)
    )
    if referenced:
        raise HTTPException(409, f"该凭据仍被 {referenced} 个项目使用，请先更换项目凭据")
    db.delete(item)
    audit(db, user, "delete_credential", "credential", item.id, item.name)
    db.commit()
    return {"ok": True}


@router.post("/api/credentials/test-git")
def test_git_connection(body: GitConnectionTest, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    raw_url = body.git_url.strip()
    url, url_branch, source_path = git_source_location(raw_url, body.git_branch)
    if not url:
        raise HTTPException(400, "请填写 Git 仓库地址")
    credential = credential_for_user(db, user, body.credential_id)
    env = dict(os.environ)
    key_path = None
    askpass_path = None
    secret = ""
    if credential:
        secret = decrypt(credential.secret_encrypted) or ""
        if credential.auth_type in ("token", "password") and url.startswith(("http://", "https://")):
            # Do not place a password/token in a subprocess argument.  Git
            # exposes an authenticated URL through process inspection while a
            # slow TFS/GitLab request is in flight.
            handle = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False, prefix="yunzhou-git-askpass-")
            handle.write('#!/bin/sh\ncase "$1" in\n  *Username*) printf "%s" "$YUNZHOU_GIT_USERNAME" ;;\n  *) printf "%s" "$YUNZHOU_GIT_PASSWORD" ;;\nesac\n')
            handle.close()
            Path(handle.name).chmod(0o700)
            askpass_path = handle.name
            env["GIT_ASKPASS"] = askpass_path
            env["GIT_TERMINAL_PROMPT"] = "0"
            env["YUNZHOU_GIT_USERNAME"] = credential.username or "oauth2"
            env["YUNZHOU_GIT_PASSWORD"] = secret
        elif credential.auth_type == "ssh_key":
            handle = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False, prefix="yunzhou-git-key-")
            handle.write(secret)
            handle.close()
            Path(handle.name).chmod(0o600)
            key_path = handle.name
            env["GIT_SSH_COMMAND"] = f"ssh -i {shlex.quote(key_path)} -o StrictHostKeyChecking=no"
    proxy = get_proxy_config(db)
    route = "服务器直连"
    if proxy and proxy.enabled and (proxy.http_proxy or proxy.https_proxy):
        env["HTTP_PROXY"] = proxy.http_proxy or proxy.https_proxy
        env["HTTPS_PROXY"] = proxy.https_proxy or proxy.http_proxy
        env["NO_PROXY"] = proxy.no_proxy or ""
        route = "系统应用代理"
    try:
        branch = url_branch
        # TFS may keep ``ls-remote --heads`` open while enumerating the entire
        # collection.  A shallow clone exercises the same route as the real
        # source staging job and checks one requested branch only.  Do not use
        # ``--no-checkout`` here: some TFS HTTP servers leave that transfer
        # open, while the ordinary shallow clone completes normally.
        with tempfile.TemporaryDirectory(prefix="yunzhou-git-test-") as directory:
            command = ["git", "clone", "--depth=1", "--single-branch"]
            if branch:
                command.extend(["--branch", branch])
            command.extend([url, directory])
            result = subprocess.run(command, capture_output=True, text=True, timeout=20, env=env)
            revision = ""
            if not result.returncode:
                revision_result = subprocess.run(
                    ["git", "-C", directory, "rev-parse", "HEAD"],
                    capture_output=True, text=True, timeout=10, env=env,
                )
                revision = revision_result.stdout.strip()[:12] if not revision_result.returncode else ""
        if result.returncode:
            message = (result.stderr or result.stdout or "").lower()
            if not credential and any(marker in message for marker in ("could not read username", "authentication failed", "http basic", "401", "403")):
                raise HTTPException(401, "该仓库需要访问凭据；请添加只读 Git 凭据后再测试。公共仓库无需配置凭据。")
            if branch and "remote branch" in message and "not found" in message:
                raise HTTPException(404, f"仓库可以连接，但没有找到分支“{branch}”。请填写仓库实际分支后再保存，例如 master、develop 或 release 分支。")
            raise HTTPException(502, "Git 仓库连接失败，请检查地址、凭据和网络")
        return {"ok": True, "message": "仓库连接和凭据验证通过", "branch": branch or "全部分支", "revision": revision, "network_route": route, "source_path": ("/" + source_path) if source_path else "/（仓库根目录）"}
    except subprocess.TimeoutExpired:
        # TFS can serialize concurrent clone requests.  Do not turn a slow
        # server into a misleading credentials/network error: project
        # creation may continue and the durable analysis worker will perform
        # the authoritative pull without keeping this dialog spinning.
        return {
            "ok": True,
            "pending": True,
            "message": "TFS 响应较慢，已允许保存；后台会继续拉取并核验该分支。",
            "branch": body.git_branch or "待后台确认",
            "revision": None,
            "network_route": route,
            "source_path": ("/" + source_path) if source_path else "/（仓库根目录）",
        }
    finally:
        if key_path:
            Path(key_path).unlink(missing_ok=True)
        if askpass_path:
            Path(askpass_path).unlink(missing_ok=True)
