"""Project basic settings updates, kept separate from release creation."""

import json
import re

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select, text
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..config import decrypt
from ..database import get_db
from ..deployer import configure_platform_gateway
from ..deployment.gateway_services import (
    ensure_domain_ports_available,
    project_gateway_targets,
    runtime_service_gateway_routes,
)
from ..deployment.settings import get_deployment_settings
from ..git_credentials import credential_for_user
from ..models import DeployStatus, Deployment, Node, Project, ProjectDomainConfig, Role, SourceType, User
from ..schemas import ProjectOut, ProjectUpdate


router = APIRouter()


@router.patch("/api/projects/{item_id}", response_model=ProjectOut)
def update_project(item_id: str, body: ProjectUpdate, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    old_name, old_domain, old_container_port, old_host_port = item.name, item.domain, item.container_port, item.host_port
    if body.name is not None:
        item.name = body.name.strip()
        if not item.name:
            raise HTTPException(400, "项目名称不能为空")
    if body.domain is not None:
        domain = body.domain.strip().lower()
        if domain and not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
            raise HTTPException(400, "域名格式不正确")
        if domain:
            config = db.get(ProjectDomainConfig, item_id)
            defaults = get_deployment_settings(db)
            db.execute(text("SELECT pg_advisory_xact_lock(hashtext('domain-config-listeners'))"))
            ensure_domain_ports_available(db, item_id, domain, config.http_port if config else defaults.default_domain_http_port, config.https_enabled if config else False, config.https_port if config else defaults.default_domain_https_port)
        item.domain = domain or None
    fields_set = body.model_fields_set
    for field in ("container_port", "host_port", "load_balance_enabled", "replica_count", "load_balance_strategy", "deployment_mode", "release_strategy", "image_retention_count"):
        if field in fields_set and (field not in {"replica_count", "load_balance_strategy", "deployment_mode", "release_strategy", "image_retention_count"} or getattr(body, field) is not None):
            setattr(item, field, bool(body.load_balance_enabled) if field == "load_balance_enabled" else getattr(body, field))
    source_changed = False
    if "git_url" in fields_set:
        next_url = body.git_url.strip() if body.git_url else None
        if item.source_type == SourceType.git and next_url != item.git_url:
            source_changed = True
        item.git_url = next_url
    if "git_branch" in fields_set and body.git_branch:
        next_branch = body.git_branch.strip()
        if not next_branch:
            raise HTTPException(400, "Git 分支不能为空")
        if item.source_type == SourceType.git and next_branch != item.git_branch:
            # A Git cache and its analysis belong to one branch. Never reuse
            # them after changing branches, even if the previous branch name
            # was only a typo.
            source_changed = True
        item.git_branch = next_branch
    if "git_credential_id" in fields_set:
        credential_for_user(db, user, body.git_credential_id)
        item.git_credential_id = body.git_credential_id
    if "git_repositories" in fields_set and body.git_repositories is not None:
        for repository in body.git_repositories:
            credential_for_user(db, user, repository.credential_id)
        item.git_repositories_json = json.dumps([row.model_dump() for row in body.git_repositories], ensure_ascii=False)
    if source_changed:
        item.source_path = None
        item.integration_analysis_json = json.dumps({
            "status": "source_missing",
            "phase": "source_missing",
            "progress": 0,
            "summary": "Git 来源已修改，请重新拉取并分析源码后再发布。",
        }, ensure_ascii=False)
    db.flush()
    if body.domain is not None and item.domain != old_domain:
        deployment = db.scalar(select(Deployment).where(Deployment.project_id == item.id, Deployment.status == DeployStatus.success, Deployment.host_port.is_not(None)).order_by(desc(Deployment.created_at)).limit(1))
        if deployment:
            node, config = db.get(Node, deployment.node_id), db.get(ProjectDomainConfig, item.id)
            if node:
                deployment.access_url = configure_platform_gateway(
                    db, deployment, node, deployment.host_port, item.domain,
                    http_port=config.http_port if config else 80, https_enabled=config.https_enabled if config else False,
                    https_port=config.https_port if config else 443, redirect_https=config.redirect_https if config else True,
                    certificate=decrypt(config.certificate_encrypted) if config else None,
                    private_key=decrypt(config.private_key_encrypted) if config else None,
                    upstreams=project_gateway_targets(db, deployment, node),
                    route_groups=runtime_service_gateway_routes(db, item, deployment, node) or None,
                    strategy=item.load_balance_strategy,
                )
    audit(db, user, "update_project", "project", item.id, f"name:{old_name}->{item.name}; domain:{old_domain}->{item.domain}; container_port:{old_container_port}->{item.container_port}; host_port:{old_host_port}->{item.host_port}")
    db.commit()
    db.refresh(item)
    return item
