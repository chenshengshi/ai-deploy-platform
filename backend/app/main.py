import re
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .audit_routes import router as audit_routes_router
from .auth import SESSION_COOKIE_NAME, require, user_from_token
from .auth_routes import router as auth_router
from .user_management import router as user_management_router
from .backup import router as backup_router
from .bootstrap.startup import startup
from .certificate_routes import router as certificate_routes_router
from .chat.deployment_followup_routes import router as deployment_followup_routes_router
from .chat.routes import router as chat_routes_router
from .chat.service import chat_service
from .config import settings
from .database import SessionLocal, get_db
from .git_credentials import router as git_credentials_router
from .deployment.gateway_routes import router as gateway_routes_router
from .node_management import require_reachable_node, router as node_management_router
from .models import Deployment, Project, ProjectAccess, Role, User
from .deployment.plan_route import router as deployment_plan_router
from .deployment.retry_route import router as deployment_retry_router
from .deployment.external_preflight import validate_external_integrations_for_deploy
from .deployment.recovery_route import router as deployment_recovery_router
from .deployment.container_access import router as container_access_router
from .deployment.registry import router as registry_router
from .deployment.deletion import router as deployment_deletion_router
from .deployment.release_routes import plan_log, router as release_routes_router
from .deployment.inspection_routes import (
    restart_deployment_runtime_action as _restart_deployment_runtime,
    router as inspection_routes_router,
)
from .deployment.runtime_view_routes import router as runtime_view_routes_router
from .deployment.lifecycle_routes import (
    rollback_deployment,
    router as lifecycle_routes_router,
    start_stopped_deployment,
    stop,
)
from .deployment.node_migration import router as node_migration_router
from .project_data.analysis_routes import router as analysis_routes_router
from .project_data.quick_release import router as quick_release_router
from .project_data.integration_verification import router as integration_test_router
from .project_data.deletion import router as project_deletion_router
from .project_data.managed_credentials import router as managed_credentials_router
from .project_data.data_exposures import router as data_exposures_router
from .project_data.resource_routes import router as resource_routes_router
from .project_data.update_routes import router as project_update_routes_router
from .project_setup import router as project_setup_router
from .project_runtime_config import router as project_runtime_config_router
from .system_settings.ai import router as ai_settings_router
from .system_settings.network import router as network_settings_router
from .system_settings.deployment import router as deployment_settings_router
from .system_settings.security import router as security_settings_router
from .system_settings.branding import router as branding_settings_router
from .open_api.token_routes import router as open_api_token_router
from .open_api.deployment_routes import router as open_api_deployment_router
from .schemas import (
    ChatIn,
    ChatOut,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    startup()
    yield


app = FastAPI(title=settings.app_name, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[value.strip().rstrip("/") for value in settings.cors_origins.split(",") if value.strip()],
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)
app.include_router(backup_router)
app.include_router(deployment_plan_router)
app.include_router(deployment_retry_router)
app.include_router(deployment_recovery_router)
app.include_router(certificate_routes_router)
app.include_router(container_access_router)
app.include_router(registry_router)
app.include_router(project_deletion_router)
app.include_router(managed_credentials_router)
app.include_router(data_exposures_router)
app.include_router(resource_routes_router)
app.include_router(project_update_routes_router)
app.include_router(deployment_deletion_router)
app.include_router(release_routes_router)
app.include_router(inspection_routes_router)
app.include_router(runtime_view_routes_router)
app.include_router(lifecycle_routes_router)
app.include_router(node_migration_router)
app.include_router(gateway_routes_router)
app.include_router(chat_routes_router)
app.include_router(deployment_followup_routes_router)
app.include_router(ai_settings_router)
app.include_router(audit_routes_router)
app.include_router(node_management_router)
app.include_router(git_credentials_router)
app.include_router(project_setup_router)
app.include_router(project_runtime_config_router)
app.include_router(network_settings_router)
app.include_router(deployment_settings_router)
app.include_router(security_settings_router)
app.include_router(branding_settings_router)
app.include_router(open_api_token_router)
app.include_router(open_api_deployment_router)
app.include_router(auth_router)
app.include_router(user_management_router)
app.include_router(integration_test_router)
app.include_router(analysis_routes_router)
app.include_router(quick_release_router)


@app.post("/api/chat", response_model=ChatOut)
def chat(body: ChatIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return chat_service(
        body,
        db,
        user,
        restart_deployment_runtime=_restart_deployment_runtime,
        plan_log=plan_log,
        require_reachable_node=require_reachable_node,
        rollback_deployment=rollback_deployment,
        start_stopped_deployment=start_stopped_deployment,
        stop_deployment_action=stop,
        validate_external_integrations_for_deploy=validate_external_integrations_for_deploy,
    )


def _request_user(request: Request, db: Session) -> User | None:
    authorization = request.headers.get("authorization", "")
    token = (
        authorization.split(" ", 1)[1].strip()
        if authorization.lower().startswith("bearer ")
        else request.cookies.get(SESSION_COOKIE_NAME)
    )
    try:
        return user_from_token(token, db)
    except HTTPException:
        return None


def _user_can_access_project(db: Session, user: User, project_id: str) -> bool:
    if user.role == Role.admin:
        return True
    return bool(db.scalar(select(Project.id).where(
        Project.id == project_id,
        (Project.owner_id == user.id) | Project.id.in_(select(ProjectAccess.project_id).where(ProjectAccess.user_id == user.id)),
    )))


def _user_can_access_deployment(db: Session, user: User, deployment_id: str) -> bool:
    if user.role == Role.admin:
        return True
    project_id = db.scalar(
        select(Project.id)
        .join(Deployment, Deployment.project_id == Project.id)
        .where(
            Deployment.id == deployment_id,
            (Project.owner_id == user.id) | Project.id.in_(select(ProjectAccess.project_id).where(ProjectAccess.user_id == user.id)),
        )
    )
    return bool(project_id)


@app.middleware("http")
async def enforce_project_ownership(request: Request, call_next):
    """Apply object ownership to every project/deployment HTTP endpoint."""
    project_match = re.match(r"^/api/projects/([^/]+)(?:/|$)", request.url.path)
    deployment_match = re.match(r"^/api/deployments/([^/]+)(?:/|$)", request.url.path)
    if project_match or deployment_match:
        with SessionLocal() as db:
            user = _request_user(request, db)
            allowed = True
            if user and project_match:
                allowed = _user_can_access_project(db, user, project_match.group(1))
            elif user and deployment_match:
                allowed = _user_can_access_deployment(db, user, deployment_match.group(1))
            if user and not allowed:
                return JSONResponse(status_code=404, content={"detail": "资源不存在"})
    return await call_next(request)




@app.get("/api/health")
def health():
    return {"status": "ok", "name": settings.app_name}


