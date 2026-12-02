"""Close obsolete release history after a verified node migration."""

from __future__ import annotations

from sqlalchemy import select

from ..models import Deployment, DeploymentPortReservation, Project, ProjectReplica
from ..release_storage import remove_release_storage


def clear_pre_migration_history(db, project: Project, current: Deployment) -> int:
    """Discard records that belonged to the node before a successful move.

    A node migration is not a rollback-capable version change: the old node's
    release directory, images and volumes are deliberately removed after the
    destination passes verification.  Retaining those rows would advertise
    an impossible "switch" action.  Keep only the destination migration row,
    whose log remains the complete audit trail for the move.
    """
    previous = db.scalars(
        select(Deployment).where(
            Deployment.project_id == project.id,
            Deployment.id != current.id,
        )
    ).all()
    removed_ids = [item.id for item in previous]
    if not removed_ids:
        return 0
    db.query(ProjectReplica).filter(ProjectReplica.deployment_id.in_(removed_ids)).delete(
        synchronize_session=False
    )
    db.query(DeploymentPortReservation).filter(
        DeploymentPortReservation.deployment_id.in_(removed_ids)
    ).delete(synchronize_session=False)
    for item in previous:
        db.delete(item)
    db.flush()
    for deployment_id in removed_ids:
        remove_release_storage(deployment_id)
    return len(removed_ids)
