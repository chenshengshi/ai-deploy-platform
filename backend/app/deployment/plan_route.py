"""Read-only deployment planning endpoint."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..auth import current_user
from ..database import get_db
from ..models import Node, Project, User
from .view_service import make_deployment_plan


router = APIRouter()


@router.get("/api/projects/{item_id}/deployment-plan")
def project_deployment_plan(item_id: str, node_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    project, node = db.get(Project, item_id), db.get(Node, node_id)
    if not project or not node:
        raise HTTPException(404, "项目或节点不存在")
    return make_deployment_plan(project, node, db)
