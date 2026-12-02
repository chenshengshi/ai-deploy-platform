"""Runtime overview, scale and replica status API routes."""

import re

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..auth import current_user, require
from ..database import get_db
from ..models import DeployStatus, Deployment, Node, Project, Role, User
from ..runtime_topology import _service_role
from ..schemas import ScaleProjectIn
from .runtime_snapshot import runtime_snapshot
from .scaling import scale_project_service_all, scale_single_service


router = APIRouter()


@router.get("/api/projects/{item_id}/runtime")
def project_runtime(item_id: str, refresh: bool = False, db: Session = Depends(get_db), _: User = Depends(current_user)):
    project = db.get(Project, item_id)
    if not project:
        raise HTTPException(404, "项目不存在")
    rows = db.scalars(select(Deployment).where(Deployment.project_id == item_id).order_by(desc(Deployment.created_at))).all()
    priority = {DeployStatus.success: 0, DeployStatus.running: 1, DeployStatus.queued: 2, DeployStatus.stopped: 3}
    # Runtime is an operational view, not a release-history view.  Once a
    # project has a live/pending release, old stopped migration records must
    # not appear as a second environment with zero containers.
    has_live_or_pending = any(row.status in (DeployStatus.success, DeployStatus.running, DeployStatus.queued) for row in rows)
    latest_by_node = {}
    for deployment in rows:
        if has_live_or_pending and deployment.status == DeployStatus.stopped:
            continue
        selected = latest_by_node.get(deployment.node_id)
        if deployment.status in priority and (selected is None or priority[deployment.status] < priority[selected.status]):
            latest_by_node[deployment.node_id] = deployment
    environments = []
    for deployment in latest_by_node.values():
        node = db.get(Node, deployment.node_id)
        entry = {
            "deployment_id": deployment.id,
            "node": {"id": node.id, "name": node.name, "address": node.public_address or node.host} if node else None,
            "release": deployment.release, "status": deployment.status.value, "host_port": deployment.host_port,
            "access_url": deployment.access_url, "created_at": deployment.created_at, "containers": [], "dependencies": {},
        }
        if deployment.release and deployment.status in (DeployStatus.running, DeployStatus.success, DeployStatus.stopped):
            try:
                snapshot = runtime_snapshot(deployment, db, force=refresh)
                entry.update({"release_dir": snapshot["release_dir"], "containers": snapshot["containers"], "dependencies": snapshot["dependencies"], "resources": snapshot["resources"]})
            except Exception as exc:
                entry["runtime_error"] = str(exc)
        environments.append(entry)
    return {"project_id": project.id, "project_name": project.name, "environments": environments}


@router.post("/api/projects/{item_id}/scale")
def scale_project(item_id: str, body: ScaleProjectIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return scale_project_service_all(item_id, body, db, user)


@router.post("/api/projects/{item_id}/services/{service_name}/scale")
def scale_project_service(item_id: str, service_name: str, body: ScaleProjectIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return scale_single_service(item_id, service_name, body, db, user)


@router.get("/api/projects/{item_id}/replicas")
def project_replicas(item_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    project = db.get(Project, item_id)
    if not project:
        raise HTTPException(404, "项目不存在")
    desired = max(1, int(project.replica_count or 1)) if project.load_balance_enabled else 1
    deployment = db.scalar(select(Deployment).where(
        Deployment.project_id == item_id, Deployment.status == DeployStatus.success, Deployment.host_port.is_not(None),
    ).order_by(desc(Deployment.created_at)))
    if not deployment:
        return {"desired": desired, "ready": 0, "access_url": None, "instances": [], "gateway": None}
    node = db.get(Node, deployment.node_id)
    instances, ready = [], 0
    try:
        snapshot = runtime_snapshot(deployment, db)
    except Exception:
        snapshot = None
    gateway_info = {
        "status": "running" if deployment.access_url else "unknown", "node": node.name if node else None,
        "address": (node.public_address or node.host) if node else None, "configured": bool(deployment.access_url),
        "routing_mode": "nginx" if deployment.access_url else "direct", "upstream_count": 0, "upstream": None,
        "access_url": deployment.access_url, "domain": project.domain,
        "https_enabled": str(deployment.access_url or "").startswith("https://"),
    }
    service_pools = []
    try:
        if snapshot is None:
            raise RuntimeError("runtime unavailable")
        grouped: dict[str, dict] = {}
        for container in snapshot.get("containers", []):
            service = str(container.get("service") or project.slug)
            role, scalable = _service_role(project, service)
            pool = grouped.setdefault(service, {"service": service, "role": role, "scalable": scalable, "desired": 0, "ready": 0, "instances": []})
            status_text = str(container.get("status") or container.get("state") or "unknown")
            running = status_text.lower().startswith("up") or "running" in status_text.lower()
            port_match = re.search(r"(?:0\.0\.0\.0|\[::\]|:::?):(\d+)->", str(container.get("ports") or ""))
            instance = {"name": container.get("name"), "port": int(port_match.group(1)) if port_match else None, "status": "running" if running else status_text, "primary": container.get("instance_role") != "replica"}
            pool["instances"].append(instance)
            pool["desired"] += 1
            pool["ready"] += 1 if running else 0
            instances.append(instance)
            ready += 1 if running else 0
        service_pools = sorted(grouped.values(), key=lambda row: ({"frontend": 0, "backend": 1, "app": 2, "worker": 3, "data": 4}.get(row["role"], 5), row["service"]))
        gateway_info["upstream_count"] = sum(pool["ready"] for pool in service_pools if pool["scalable"])
    except Exception:
        service_pools = []
    return {"desired": desired, "ready": ready, "access_url": deployment.access_url, "instances": instances, "gateway": gateway_info, "services": service_pools}
