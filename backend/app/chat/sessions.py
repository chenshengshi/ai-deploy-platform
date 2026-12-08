"""Chat-session access control and API projection helpers."""

from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import ChatMessage, ChatSession, Project, Role, User
from .session_state import session_task_state


def chat_session_for_user(db: Session, session_id: str, user: User) -> ChatSession:
    session = db.get(ChatSession, session_id)
    if not session or (user.role != Role.admin and session.owner_id != user.id):
        raise HTTPException(404, "对话不存在或无权访问")
    return session


def reusable_chat_session(
    db: Session,
    user: User,
    *,
    project_id: str | None = None,
) -> ChatSession | None:
    """Return the user's current conversation for one project/context.

    A deployment produces several automatic updates (analysis, queueing,
    progress and verification).  They belong to one continuous conversation,
    not one new item per update.  Archived conversations are deliberately
    excluded: restoring or starting a new one remains an explicit user act.
    """
    query = select(ChatSession).where(
        ChatSession.owner_id == user.id,
        ChatSession.archived == False,
    )
    if project_id:
        query = query.where(ChatSession.project_id == project_id)
    else:
        query = query.where(ChatSession.project_id.is_(None))
    return db.scalar(query.order_by(ChatSession.updated_at.desc()).limit(1))


def chat_session_dict(db: Session, session: ChatSession) -> dict:
    project = db.get(Project, session.project_id) if session.project_id else None
    message_count = db.scalar(select(func.count(ChatMessage.id)).where(ChatMessage.session_id == session.id)) or 0
    latest_message = db.scalar(
        select(ChatMessage)
        .where(ChatMessage.session_id == session.id)
        .order_by(ChatMessage.created_at.desc())
        .limit(1)
    )
    has_active_task, active_task_label = session_task_state(
        db,
        session,
        latest_message.action if latest_message else None,
    )
    return {
        "id": session.id,
        "title": session.title,
        "project_id": session.project_id,
        "project_name": project.name if project else "全局助手",
        "node_id": session.node_id,
        "ai_config_id": session.ai_config_id,
        "pending_intent": session.pending_intent,
        "visibility": session.visibility,
        "archived": session.archived,
        "latest_action": latest_message.action if latest_message else None,
        "has_active_task": has_active_task,
        "active_task_label": active_task_label,
        "message_count": message_count,
        "created_at": session.created_at,
        "updated_at": session.updated_at,
    }
