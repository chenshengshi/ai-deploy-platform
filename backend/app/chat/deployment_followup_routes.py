"""Deployment AI follow-up API route."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..auth import current_user
from ..database import get_db
from .deployment_followup import deployment_ai_followup_service


router = APIRouter()


@router.get("/api/deployments/{item_id}/ai-followup")
def deployment_ai_followup(item_id: str, db: Session = Depends(get_db), user=Depends(current_user)):
    return deployment_ai_followup_service(item_id, db, user)
