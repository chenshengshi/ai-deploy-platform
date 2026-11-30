"""Project environment and runtime image configuration routes."""

import json
import re

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .audit import audit
from .auth import require
from .config import encrypt
from .database import get_db
from .models import Project, Role, User
from .project_data.integration_analysis import _runtime_service_versions
from .schemas import ProjectOut

router = APIRouter()


@router.put("/api/projects/{item_id}/environment")
def update_project_environment(item_id: str, body: dict, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    env_text = str(body.get("env_text") or "")
    invalid = [line for line in env_text.splitlines() if line.strip() and not line.lstrip().startswith("#") and "=" not in line]
    if invalid:
        raise HTTPException(400, "环境变量格式应为 KEY=VALUE，每行一项")
    # Older screens stored platform selection flags in project source env.
    # Remove them on every save and persist choices as platform policy instead.
    values = {}
    kept_lines = []
    for line in env_text.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            key = key.strip()
            if key in {"YUNZHOU_MYSQL_MODE", "YUNZHOU_REDIS_MODE", "YUNZHOU_POSTGRES_MODE"}:
                values[key.removeprefix("YUNZHOU_").removesuffix("_MODE").lower()] = value.strip()
                continue
        kept_lines.append(line)
    requested_modes = body.get("integration_modes") or values
    if requested_modes:
        policy = dict(item.integration_policy)
        for service in ("mysql", "redis", "postgres"):
            if service in requested_modes:
                policy[service] = "external" if str(requested_modes[service]).lower() == "external" else "managed"
        item.integration_policy_json = json.dumps(policy, ensure_ascii=False)
    cleaned_env = "\n".join(kept_lines).strip()
    item.env_text_encrypted = encrypt(cleaned_env + "\n" if cleaned_env else "")
    # Keep the analysis summary aligned with the saved integration mode.
    # Switching MySQL/Redis/PostgreSQL to external must immediately remove the
    # misleading platform-image recommendation without requiring re-analysis.
    state = dict(item.source_analysis or {})
    if state.get("status") == "completed":
        state["runtime_services"] = _runtime_service_versions(
            item,
            state.get("deployment_plan") or {},
            db,
            state.get("workspace_path") or state.get("repository_cache_path"),
        )
        item.integration_analysis_json = json.dumps(state, ensure_ascii=False)
    audit(db, user, "update_project_environment", "project", item.id, "environment updated")
    db.commit()
    return {"ok": True}


@router.put("/api/projects/{item_id}/runtime-images", response_model=ProjectOut)
def update_project_runtime_images(item_id: str, body: dict, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    state = dict(item.source_analysis or {})
    if state.get("status") != "completed":
        raise HTTPException(409, "请等待源码分析完成后再修改运行版本")
    supported = {"Nginx": "nginx", "Redis": "redis", "MySQL": "mysql", "PostgreSQL": "postgres"}
    requested = body.get("items") or []
    requested_images = {}
    for row in requested:
        service = str(row.get("service") or "")
        image = str(row.get("image") or "").strip().lower()
        family = supported.get(service)
        if not family or not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*:[a-z0-9][a-z0-9._-]*", image):
            raise HTTPException(400, f"{service or '运行服务'}镜像格式不正确")
        if image.rsplit("/", 1)[-1].split(":", 1)[0] != family or image.endswith(":latest"):
            raise HTTPException(400, f"{service}必须使用对应的固定版本镜像，不能使用 latest")
        requested_images[service] = image
    current_rows = list(state.get("runtime_services") or [])
    editable_rows = [row for row in current_rows if row.get("editable", True)]
    if set(requested_images) != {str(row.get("service") or "") for row in editable_rows}:
        raise HTTPException(400, "请完整提交当前项目已识别的运行服务")
    overrides = dict(item.runtime_image_overrides)
    for row in current_rows:
        if not row.get("editable", True):
            continue
        service = str(row.get("service") or "")
        old_image = str(row.get("image") or "")
        new_image = requested_images[service]
        if new_image != old_image:
            row["image"] = new_image
            row["source"] = "用户修改"
            plan = state.get("deployment_plan") or {}
            for field in ("compose_yaml", "dockerfile"):
                text_value = str(plan.get(field) or "")
                if old_image and text_value:
                    plan[field] = re.sub(rf"(?<![a-zA-Z0-9._/-]){re.escape(old_image)}(?![a-zA-Z0-9._-])", new_image, text_value)
            state["deployment_plan"] = plan
            overrides[service] = new_image
    state["runtime_services"] = current_rows
    item.runtime_image_overrides_json = json.dumps(overrides, ensure_ascii=False)
    item.integration_analysis_json = json.dumps(state, ensure_ascii=False)
    audit(db, user, "update_runtime_images", "project", item.id, json.dumps(overrides, ensure_ascii=False))
    db.commit()
    db.refresh(item)
    return item

