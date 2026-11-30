"""Project data-resource discovery and guarded SQL-console routes."""

import hashlib
import json
import re
import shlex

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import current_user, require
from ..config import decrypt, settings
from ..database import get_db
from ..deployment.naming import project_directory
from ..models import AuditLog, Deployment, Node, Project, Role, User
from ..schemas import SqlConsoleIn
from ..ssh import SSHNode
from .database_operations import _execute_project_data_change, _query_project_database
from .sql_safety import data_change_confirmation_token, sql_kind


router = APIRouter()


@router.get("/api/projects/{item_id}/data-resources")
def project_data_resources(item_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    project = db.get(Project, item_id)
    if not project:
        raise HTTPException(404, "项目不存在")
    latest = db.scalar(select(Deployment).where(Deployment.project_id == item_id, Deployment.release.is_not(None)).order_by(desc(Deployment.created_at)))
    files: list[tuple[str, str]] = []
    source_label = "尚无可分析的发布版本"
    if latest:
        node = db.get(Node, latest.node_id)
        if node:
            release_dir = f"{node.work_dir.rstrip('/')}/{project_directory(project)}/{latest.release}"
            legacy_dir = f"{node.work_dir.rstrip('/')}/{project.slug}/{latest.release}"
            with SSHNode(node) as ssh:
                _, resolved = ssh.run(f"if [ -d {shlex.quote(release_dir)} ]; then printf %s {shlex.quote(release_dir)}; elif [ -d {shlex.quote(legacy_dir)} ]; then printf %s {shlex.quote(legacy_dir)}; fi")
                actual = resolved.strip()
                if actual:
                    source_label = f"版本 {latest.release} · {node.name}"
                    _, listing = ssh.run(f"find {shlex.quote(actual)} -type f \\( -iname '*.sql' -o -iname 'application*.yml' -o -iname 'application*.yaml' -o -iname 'application*.properties' -o -name 'sc.properties' -o -name 'pom.xml' -o -name 'package.json' -o -name '.yunzhou.ai.compose.yml' -o -name '.yunzhou.compose.yml' -o -name 'compose.yml' -o -name 'compose.yaml' -o -name 'docker-compose.yml' -o -name 'docker-compose.yaml' \\) -print")
                    sftp = ssh.client.open_sftp()
                    for path in listing.splitlines()[:500]:
                        try:
                            files.append((path.removeprefix(actual + "/"), sftp.open(path).read(2_000_000).decode("utf-8", "ignore")))
                        except Exception:
                            continue
                    sftp.close()
    combined_config = "\n".join(content.lower() for path, content in files if not path.lower().endswith(".sql"))
    env_text = decrypt(project.env_text_encrypted) or ""
    env_values = {line.split("=", 1)[0].strip(): line.split("=", 1)[1] for line in env_text.splitlines() if "=" in line and not line.lstrip().startswith("#")}
    analysis = json.loads(project.integration_analysis_json) if project.integration_analysis_json else {}
    detected_services = {str(name).lower() for name in analysis.get("services", [])}
    combined_evidence = combined_config + "\n" + "\n".join(env_values.keys()).lower()
    database_type = next((label for marker, label in (("jdbc:mysql", "MySQL"), ("jdbc:postgresql", "PostgreSQL"), ("jdbc:oracle", "Oracle"), ("sqlserver", "SQL Server"), ("kingbase", "人大金仓"), ("dm.jdbc", "达梦")) if marker in combined_evidence), "未识别")
    if database_type == "未识别" and ("mysql" in detected_services or any("mysql" in key.lower() or key.upper().startswith("DB_") for key in env_values)):
        database_type = "MySQL"
    password_configured = any(value and "password" in key.lower() and any(token in key.lower() for token in ("db", "mysql", "datasource")) for key, value in env_values.items()) or bool(re.search(r"(?im)^\s*[^#\n]*(?:datasource|jdbc)[^\n]*password\s*[:=]\s*\S+", combined_config))
    last_test = db.scalar(select(AuditLog).where(AuditLog.action == "test_integration", AuditLog.target_id == project.id).order_by(desc(AuditLog.created_at)).limit(1))
    sql_files = []
    destructive_words = re.compile(r"(?i)\b(drop\s+(?:table|database)|truncate\s+table|delete\s+from|alter\s+table\s+.+\s+drop\s+)\b")
    for path, content in files:
        if path.lower().endswith(".sql"):
            destructive = sorted(set(match.group(0).upper() for match in destructive_words.finditer(content)))
            sql_files.append({"path": path, "kind": "初始化脚本" if any(word in path.lower() for word in ("init", "schema", "basic")) else "增量脚本", "statements": max(1, content.count(";")), "risk": "high" if destructive else "low", "risk_reasons": destructive})
    services = [
        {"name": "Redis", "state": "configured" if "redis" in detected_services or any("redis" in key.lower() for key in env_values) or any(x in combined_config for x in ("spring.redis", "redis.host", "redis://", "image: redis")) else "not_found"},
        {"name": "MinIO", "state": "configured" if any("minio" in name or "s3" in name for name in detected_services) or any("minio" in key.lower() or "s3" in key.lower() for key in env_values) or any(x in combined_config for x in ("minio.", "image: minio", "s3.endpoint")) else "not_found"},
        {"name": "RabbitMQ", "state": "candidate" if "rabbitmq" in combined_config else "not_found"},
        {"name": "Elasticsearch", "state": "candidate" if "elasticsearch" in combined_config else "not_found"},
    ]
    high_risk = sum(1 for item in sql_files if item["risk"] == "high")
    return {"project_id": project.id, "source": source_label, "database": {"type": database_type, "connection_configured": database_type != "未识别", "password_configured": password_configured, "live_checked": bool(last_test and "mysql@" in (last_test.detail or "").lower())}, "services": services, "migrations": sql_files, "summary": f"识别到 {database_type} 配置和 {len(sql_files)} 个 SQL 文件，其中 {high_risk} 个包含高风险操作。" if sql_files else f"识别到 {database_type} 配置，未发现 SQL 迁移文件。", "next_step": "连接凭据保持隐藏。绑定并测试数据库连接、完成备份后，平台才会允许执行迁移。"}


@router.post("/api/projects/{item_id}/sql-console")
def project_sql_console(item_id: str, body: SqlConsoleIn, db: Session = Depends(get_db), user: User = Depends(require(Role.admin, Role.deployer))):
    project = db.get(Project, item_id)
    if not project:
        raise HTTPException(404, "项目不存在")
    sql = body.sql.strip()
    kind = sql_kind(sql)
    if kind == "query":
        result = _query_project_database(project, sql, db, user)
        lines = result["lines"]
        return {"kind": "query", "engine": result["engine"], "columns": lines[0].split("\t") if lines else [], "rows": [line.split("\t") for line in lines[1:]] if len(lines) > 1 else [], "row_count": result["row_count"], "truncated": result["truncated"]}
    if kind != "data_change":
        raise HTTPException(400, "SQL 控制台仅支持单条查询或 INSERT、UPDATE、DELETE；表结构请使用迁移流程")
    operation = sql.lstrip().split(None, 1)[0].upper()
    high_risk = bool(operation in {"UPDATE", "DELETE"} and not re.search(r"(?i)\bwhere\b", sql))
    token = data_change_confirmation_token(project.id, sql, settings.app_secret)
    required_phrase = "确认执行高风险数据变更" if high_risk else "确认执行数据变更"
    if body.confirm_token != token or body.confirmation != required_phrase:
        return {"kind": "data_change", "requires_confirmation": True, "high_risk": high_risk, "operation": operation, "confirm_token": token, "confirmation_phrase": required_phrase, "digest": hashlib.sha256(sql.encode()).hexdigest()[:12]}
    try:
        result = _execute_project_data_change(project, sql, db, user)
    except HTTPException as exc:
        audit(db, user, "ai_update_database", "project", project.id, json.dumps({"status": "failed", "sql": sql, "sha256": hashlib.sha256(sql.encode()).hexdigest(), "error": str(exc.detail)[:1000], "requested_via": "SQL 控制台"}, ensure_ascii=False))
        db.commit()
        raise
    return {"kind": "data_change", "requires_confirmation": False, **result}
