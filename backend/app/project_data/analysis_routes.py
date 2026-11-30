"""HTTP entry points for source analysis; execution lives in analysis_worker."""

import json
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy.orm import Session

from ..auth import require
from ..database import get_db
from ..models import Project, Role, SourceType, User
from .analysis_worker import run_project_integration_analysis
from .integration_analysis import analyze_project_integrations_service

router = APIRouter()


@router.post("/api/projects/{item_id}/integration-analysis")
def analyze_project_integrations(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return analyze_project_integrations_service(item_id, db, user)


@router.post("/api/projects/{item_id}/integration-analysis/background")
def analyze_project_integrations_background(item_id: str, tasks: BackgroundTasks, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    previous = item.source_analysis or {}
    state = {
        "status": "queued", "phase": "queued", "progress": 5,
        "summary": "项目已保存，等待后台拉取源码。" if item.source_type == SourceType.git else "源码已上传，等待后台分析。",
        "queued_at": datetime.now(timezone.utc).isoformat(),
        "previous_error": previous.get("error") or ((previous.get("preflight") or {}).get("execution") or {}).get("error"),
    }
    item.integration_analysis_json = json.dumps(state, ensure_ascii=False)
    db.commit()
    tasks.add_task(run_project_integration_analysis, item.id, user.id)
    return state
