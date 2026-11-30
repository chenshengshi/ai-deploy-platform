"""Read-only access to credentials created by the deployment platform."""

import re

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require
from ..config import decrypt
from ..database import get_db
from ..models import Project, Role, User
from ..project_setup import env_map


router = APIRouter()


def managed_credentials_service(item_id: str, db: Session, user: User) -> dict:
    item = db.get(Project, item_id)
    if not item:
        raise HTTPException(404, "项目不存在")
    user_values = env_map(decrypt(item.env_text_encrypted) or "")
    managed = env_map(item.managed_env_text or "")
    rows = []
    if user_values.get("YUNZHOU_REDIS_MODE", "managed").lower() != "external" and managed.get("YUNZHOU_REDIS_PASSWORD"):
        rows.append({"service": "redis", "label": "Redis", "scope": "项目内部网络",
                     "host": managed.get("YUNZHOU_REDIS_HOST", "redis"), "port": managed.get("YUNZHOU_REDIS_PORT", "6379"),
                     "database": managed.get("YUNZHOU_REDIS_DATABASE", "0"), "username": "", "password": managed["YUNZHOU_REDIS_PASSWORD"]})
    mysql_password = managed.get("YUNZHOU_MYSQL_PASSWORD", "") or next((
        value for key, value in managed.items() if re.search(r"(?:^|_)DB_PASSWORD$", key, re.I) and "ROOT" not in key.upper()
    ), "")
    mysql_url = next((values.get(key, "") for values in (managed, user_values)
                      for key in ("SPRING_DATASOURCE_URL", "DATABASE_URL", "JDBC_URL") if values.get(key)), "")
    mysql_url_match = re.search(r"(?i)(?:jdbc:)?mysql://([^/:?]+)(?::(\d+))?/([^?\s]+)", mysql_url)
    mysql_database = managed.get("YUNZHOU_MYSQL_DATABASE", "") or (mysql_url_match.group(3) if mysql_url_match else "")
    mysql_username = managed.get("YUNZHOU_MYSQL_USERNAME", "") or next((
        values.get(key, "") for values in (managed, user_values)
        for key in ("SPRING_DATASOURCE_USERNAME", "MYSQL_USER", "DB_USERNAME", "DB_USER") if values.get(key)
    ), "") or mysql_database
    if user_values.get("YUNZHOU_MYSQL_MODE", "managed").lower() != "external" and mysql_password:
        rows.append({"service": "mysql", "label": "MySQL", "scope": "项目内部网络",
                     "host": managed.get("YUNZHOU_MYSQL_HOST") or (mysql_url_match.group(1) if mysql_url_match else "mysql"),
                     "port": managed.get("YUNZHOU_MYSQL_PORT") or (mysql_url_match.group(2) if mysql_url_match else None) or "3306",
                     "database": mysql_database, "username": mysql_username, "password": mysql_password})
    audit(db, user, "view_managed_credentials", "project", item_id, f"services={','.join(row['service'] for row in rows)}")
    db.commit()
    return {"items": rows, "managed_only": True}


@router.get("/api/projects/{item_id}/managed-credentials")
def get_project_managed_credentials(item_id: str, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    return managed_credentials_service(item_id, db, user)
