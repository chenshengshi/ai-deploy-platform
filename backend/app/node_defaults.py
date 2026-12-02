"""One policy for selecting the platform's default deployment node."""

from fastapi import HTTPException
from sqlalchemy import select

from .models import DeploymentSettings, Node


def default_deployment_node(db) -> Node:
    """Return the configured default, with a legacy fallback only when unset.

    A configured-but-unavailable default is an error: silently picking another
    host could deploy an external system to the wrong machine.
    """
    settings = db.get(DeploymentSettings, "default")
    if settings and settings.default_node_id:
        node = db.get(Node, settings.default_node_id)
        if not node or not node.enabled:
            raise HTTPException(409, "默认部署服务器不可用，请在服务器节点中重新设置")
        return node
    node = db.scalar(select(Node).where(Node.enabled.is_(True), Node.name == "云舟"))
    node = node or db.scalar(select(Node).where(Node.enabled.is_(True)).order_by(Node.created_at))
    if not node:
        raise HTTPException(409, "当前没有可用发布服务器")
    return node
