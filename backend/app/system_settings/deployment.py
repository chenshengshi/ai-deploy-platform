"""Deployment scheduling, cache and registry settings routes."""

import re
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..database import get_db
from ..deployer import cleanup_registry_versions
from ..deployment.registry import _registry_request
from ..deployment.settings import get_deployment_settings
from ..models import Project, Role, User
from ..schemas import DeploymentSettingsIn, DeploymentSettingsOut

router = APIRouter()


@router.get("/api/settings/deployment", response_model=DeploymentSettingsOut)
def read_deployment_settings(db: Session = Depends(get_db), _: User = Depends(require(Role.admin))):
    return get_deployment_settings(db)


@router.put("/api/settings/deployment", response_model=DeploymentSettingsOut)
def update_deployment_settings(body: DeploymentSettingsIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    if body.per_node_concurrency > body.global_concurrency:
        raise HTTPException(400, "同一服务器并发数不能大于全局并发数")
    if body.external_port_start > body.external_port_end:
        raise HTTPException(400, "对外端口段起始值不能大于结束值")
    if body.external_port_end - body.external_port_start < 20:
        raise HTTPException(400, "对外端口段至少需要保留 21 个端口")
    if body.internal_port_start > body.internal_port_end:
        raise HTTPException(400, "内网实例端口段起始值不能大于结束值")
    if body.internal_port_end - body.internal_port_start < 100:
        raise HTTPException(400, "内网实例端口段至少需要保留 101 个端口")
    if not (body.internal_port_end < body.external_port_start or body.internal_port_start > body.external_port_end):
        raise HTTPException(400, "内网实例端口段不能与公网网关端口段重叠")
    if body.default_domain_http_port == body.default_domain_https_port:
        raise HTTPException(400, "HTTP 和 HTTPS 默认端口不能相同")
    reserved_ports = (body.default_domain_http_port, body.default_domain_https_port)
    if any(body.external_port_start <= port <= body.external_port_end for port in reserved_ports):
        raise HTTPException(400, "公网端口段不能包含配置的 HTTP 或 HTTPS 保留端口")
    mirror_lines = [line.strip().rstrip("/") for line in body.registry_mirrors_text.splitlines() if line.strip()]
    if len(mirror_lines) > 20:
        raise HTTPException(400, "Docker 镜像候选源最多配置 20 个")
    if any(urlsplit(line if "://" in line else "https://" + line).scheme not in {"http", "https"} or
           not urlsplit(line if "://" in line else "https://" + line).netloc for line in mirror_lines):
        raise HTTPException(400, "Docker 镜像候选源格式不正确")
    cache_paths = {
        "构建服务器缓存根目录": body.build_cache_root,
        "Maven 缓存目录": body.maven_cache_dir,
        "Gradle 缓存目录": body.gradle_cache_dir,
        "npm 缓存目录": body.npm_cache_dir,
        "pnpm 缓存目录": body.pnpm_cache_dir,
        "Yarn 缓存目录": body.yarn_cache_dir,
        "pip 缓存目录": body.pip_cache_dir,
    }
    for label, value in cache_paths.items():
        path = value.strip().rstrip("/") or "/"
        if not path.startswith("/") or "\x00" in path or any(part == ".." for part in path.split("/")):
            raise HTTPException(400, f"{label}必须是安全的绝对路径")
    image_defaults = {
        "Nginx": (body.default_nginx_image, "nginx"),
        "Redis": (body.default_redis_image, "redis"),
        "MySQL": (body.default_mysql_image, "mysql"),
        "PostgreSQL": (body.default_postgres_image, "postgres"),
    }
    for label, (value, repository) in image_defaults.items():
        image = value.strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*:[a-z0-9][a-z0-9._-]*", image):
            raise HTTPException(400, f"{label} 默认镜像必须填写完整名称和固定版本")
        if image.rsplit("/", 1)[-1].split(":", 1)[0] != repository or image.endswith(":latest"):
            raise HTTPException(400, f"{label} 默认镜像名称不正确或使用了 latest")
    item = get_deployment_settings(db)
    item.global_concurrency = body.global_concurrency
    item.per_node_concurrency = body.per_node_concurrency
    item.analysis_concurrency = body.analysis_concurrency
    item.connection_timeout_seconds = body.connection_timeout_seconds
    item.external_port_start = body.external_port_start
    item.external_port_end = body.external_port_end
    item.internal_port_start = body.internal_port_start
    item.internal_port_end = body.internal_port_end
    item.default_domain_http_port = body.default_domain_http_port
    item.default_domain_https_port = body.default_domain_https_port
    item.registry_mirrors_text = "\n".join(dict.fromkeys(mirror_lines))
    item.registry_retention_count = body.registry_retention_count
    item.registry_auto_cleanup = body.registry_auto_cleanup
    endpoint = body.registry_endpoint.strip().lower().removeprefix("http://").removeprefix("https://").rstrip("/")
    if not re.fullmatch(r"[a-z0-9.-]+(?::\d{1,5})?", endpoint):
        raise HTTPException(400, "仓库访问地址格式不正确")
    item.registry_endpoint = endpoint
    item.registry_namespace = body.registry_namespace.strip().lower()
    item.build_cache_root = body.build_cache_root.strip().rstrip("/")
    item.build_cache_max_gb = body.build_cache_max_gb
    item.builder_min_free_gb = body.builder_min_free_gb
    item.builder_workspace_ttl_hours = body.builder_workspace_ttl_hours
    item.docker_build_cache_keep_gb = body.docker_build_cache_keep_gb
    item.maven_cache_dir = body.maven_cache_dir.strip().rstrip("/")
    item.gradle_cache_dir = body.gradle_cache_dir.strip().rstrip("/")
    item.npm_cache_dir = body.npm_cache_dir.strip().rstrip("/")
    item.pnpm_cache_dir = body.pnpm_cache_dir.strip().rstrip("/")
    item.yarn_cache_dir = body.yarn_cache_dir.strip().rstrip("/")
    item.pip_cache_dir = body.pip_cache_dir.strip().rstrip("/")
    item.default_nginx_image = body.default_nginx_image.strip().lower()
    item.default_redis_image = body.default_redis_image.strip().lower()
    item.default_mysql_image = body.default_mysql_image.strip().lower()
    item.default_postgres_image = body.default_postgres_image.strip().lower()
    audit(db, user, "update_deployment_settings", "system", item.id, f"global={item.global_concurrency},per_node={item.per_node_concurrency},timeout={item.connection_timeout_seconds}")
    db.commit()
    db.refresh(item)
    return item


@router.post("/api/settings/deployment/cleanup-registry")
def cleanup_registry_now(db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    """Apply the saved retention policy immediately to platform-owned images."""
    policy = get_deployment_settings(db)
    if not policy.registry_auto_cleanup:
        return {"ok": True, "repository_count": 0, "removed_count": 0, "removed": [], "message": "自动清理已关闭，未删除任何版本"}
    repositories = _registry_request("GET", "/_catalog?n=1000").json().get("repositories") or []
    namespace = (policy.registry_namespace or "yunzhou").strip("/") + "/"
    projects = db.scalars(select(Project)).all()
    removed = []
    touched = 0
    for repository in repositories:
        if not repository.startswith(namespace):
            continue
        tail = repository[len(namespace):]
        project = next((item for item in projects if tail == item.slug or tail.startswith(item.slug + "-")), None)
        touched += 1
        for tag in cleanup_registry_versions(db, project, repository):
            removed.append(f"{repository}:{tag}")
    audit(db, user, "cleanup_registry_now", "registry", None, f"repositories={touched},removed={len(removed)}")
    db.commit()
    return {
        "ok": True,
        "repository_count": touched,
        "removed_count": len(removed),
        "removed": removed,
        "message": f"已检查 {touched} 个仓库，清理 {len(removed)} 个旧版本",
    }

