"""Public release lifecycle endpoints backed by isolated lifecycle actions."""

from urllib.parse import urlsplit

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..auth import require
from ..config import decrypt
from ..database import get_db
from ..deployer import configure_platform_gateway
from ..models import Deployment, DeploymentSettings, Node, Project, ProjectDomainConfig, Role, User
from .gateway_services import project_gateway_targets, runtime_service_gateway_routes
from .runtime_rollback import rollback_deployment_action
from .runtime_start import start_stopped_deployment_action
from .runtime_stop import stop_deployment_action, stop_project_runtime_action


router = APIRouter()


@router.post("/api/deployments/{item_id}/stop")
def stop(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return stop_deployment_action(item_id, db, user)


@router.post("/api/projects/{item_id}/runtime/stop")
def stop_project_runtime(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return stop_project_runtime_action(item_id, db, user)


@router.post("/api/deployments/{item_id}/start")
def start_stopped_deployment(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return start_stopped_deployment_action(item_id, db, user)


def rollback_deployment(item_id: str, db: Session, user: User):
    def apply_gateway(item: Deployment, target_project: Project, target_node: Node) -> str:
        domain_config = db.get(ProjectDomainConfig, target_project.id)
        defaults = db.get(DeploymentSettings, "default")
        access = configure_platform_gateway(
            db, item, target_node, int(item.host_port), target_project.domain,
            http_port=domain_config.http_port if domain_config else (defaults.default_domain_http_port if defaults else 80),
            https_enabled=domain_config.https_enabled if domain_config else False,
            https_port=domain_config.https_port if domain_config else (defaults.default_domain_https_port if defaults else 443),
            redirect_https=domain_config.redirect_https if domain_config else True,
            certificate=decrypt(domain_config.certificate_encrypted) if domain_config else None,
            private_key=decrypt(domain_config.private_key_encrypted) if domain_config else None,
            upstreams=project_gateway_targets(db, item, target_node),
            route_groups=runtime_service_gateway_routes(db, target_project, item, target_node) or None,
            strategy=target_project.load_balance_strategy,
        )
        old_path = urlsplit(item.access_url or "").path
        return access.rstrip("/") + old_path if old_path and old_path != "/" else access
    return rollback_deployment_action(item_id, db, user, apply_gateway)


@router.post("/api/deployments/{item_id}/rollback")
def rollback_deployment_route(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return rollback_deployment(item_id, db, user)
