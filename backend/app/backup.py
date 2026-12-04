import json
import hashlib
import hmac
import re
import shutil
import tarfile
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from cryptography.fernet import InvalidToken
from sqlalchemy import DateTime, Enum as SqlEnum, select
from sqlalchemy.orm import Session

from .ai import analyze_backup_scope
from .audit import audit, cleanup_audit_logs
from .auth import require
from .config import settings
from .config import decrypt
from .database import Base, SessionLocal, get_db
from .deployment.runtime_snapshot import runtime_snapshot
from .models import Deployment, DeployStatus, Project, Role, SourceType, User


router = APIRouter()
BACKUP_TIMEZONE = ZoneInfo("Asia/Shanghai")
BACKUP_EXCLUDED_DIRS = {
    "node_modules", ".git", ".venv", "venv", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".next", ".nuxt", "dist", "build", "target",
}
_backup_scheduler_started = False
_backup_lock = threading.Lock()
_restore_lock = threading.Lock()
_last_audit_cleanup_date: str | None = None


def encryption_key_fingerprint() -> str:
    """A comparison-only marker; the encryption key is never put in a backup."""
    return hashlib.sha256(settings.fernet_key).hexdigest()


def _validate_backup_encryption(manifest: dict, payload: dict) -> None:
    """Reject a restore before replacing data when encrypted values cannot decrypt.

    Old backups did not carry a fingerprint, so also probe an actual encrypted
    value.  This keeps those backups safe instead of letting the API restart
    later with an opaque ``InvalidToken`` error.
    """
    expected = str(manifest.get("encryption_key_fingerprint") or "")
    if expected and not hmac.compare_digest(expected, encryption_key_fingerprint()):
        raise HTTPException(
            409,
            "备份使用的加密密钥与当前环境不一致；请先配置来源平台的 ENCRYPTION_KEY（若来源未设置该项，则使用同一 APP_SECRET）后重试恢复。",
        )
    for rows in payload.values():
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            for key, value in row.items():
                if not (key.endswith("_encrypted") and isinstance(value, str) and value):
                    continue
                try:
                    decrypt(value)
                except InvalidToken as exc:
                    raise HTTPException(
                        409,
                        "备份中的加密配置无法用当前密钥解密；请先配置来源平台的 ENCRYPTION_KEY（若来源未设置该项，则使用同一 APP_SECRET）后重试恢复。",
                    ) from exc
                return


def backup_items() -> list[dict]:
    root = Path(settings.backup_root)
    root.mkdir(parents=True, exist_ok=True)
    items = []
    for path in sorted(root.glob("yunzhou-backup-*.tar.gz"), key=lambda x: x.stat().st_mtime, reverse=True):
        stat = path.stat()
        items.append({
            "name": path.name,
            "size": stat.st_size,
            "created_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc),
        })
    return items


def backup_config_path() -> Path:
    return Path(settings.backup_root) / "backup-settings.json"


def load_backup_config() -> dict:
    defaults = {"enabled": False, "time": "02:00", "retention": 10, "last_run_date": None}
    path = backup_config_path()
    try:
        saved = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except (OSError, json.JSONDecodeError):
        saved = {}
    return {**defaults, **saved}


def save_backup_config(config: dict) -> None:
    path = backup_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")


def backup_tar_filter(info: tarfile.TarInfo):
    parts = PurePosixPath(info.name).parts
    if any(part in BACKUP_EXCLUDED_DIRS for part in parts):
        return None
    if info.name.endswith((".pyc", ".pyo", ".log")):
        return None
    return info


def backup_source_inventory() -> dict:
    root = Path(settings.platform_data_root) / "projects"
    extensions: dict[str, int] = {}
    excluded_found: set[str] = set()
    files = 0
    if root.exists():
        for path in root.rglob("*"):
            if any(part in BACKUP_EXCLUDED_DIRS for part in path.parts):
                excluded_found.update(part for part in path.parts if part in BACKUP_EXCLUDED_DIRS)
                continue
            if path.is_file():
                files += 1
                suffix = path.suffix.lower() or "无扩展名"
                extensions[suffix] = extensions.get(suffix, 0) + 1
    type_map = {
        ".js": "JavaScript", ".jsx": "React", ".ts": "TypeScript",
        ".tsx": "React/TypeScript", ".py": "Python", ".java": "Java",
        ".go": "Go", ".php": "PHP", ".vue": "Vue", ".cs": ".NET",
        ".sql": "SQL/迁移脚本",
    }
    source_types = sorted({label for ext, label in type_map.items() if extensions.get(ext)})
    return {
        "file_count": files,
        "extensions": dict(sorted(extensions.items(), key=lambda item: item[1], reverse=True)[:20]),
        "source_types": source_types,
        "excluded": sorted(BACKUP_EXCLUDED_DIRS),
        "excluded_found": sorted(excluded_found),
    }


def perform_backup(db: Session, user: User | None = None) -> dict:
    if not _backup_lock.acquire(blocking=False):
        raise HTTPException(409, "已有备份任务正在执行")
    now_local = datetime.now(BACKUP_TIMEZONE)
    stamp = now_local.strftime("%Y%m%d-%H%M%S")
    root = Path(settings.backup_root)
    root.mkdir(parents=True, exist_ok=True)
    target = root / f"yunzhou-backup-{stamp}.tar.gz"
    temp_dir = Path(tempfile.mkdtemp(prefix="yunzhou-backup-", dir=root))
    try:
        # Keep backups portable and inspectable.  This uses the application's
        # SQLAlchemy metadata, so no PostgreSQL client needs to be installed
        # in the platform API container.
        dump_file = temp_dir / "database.json"
        database_export = {}
        for table in Base.metadata.sorted_tables:
            rows = db.execute(select(table)).mappings().all()
            database_export[table.name] = [dict(row) for row in rows]
        dump_file.write_text(
            json.dumps(
                database_export,
                ensure_ascii=False,
                indent=2,
                default=lambda value: value.isoformat() if hasattr(value, "isoformat") else str(value),
            ),
            encoding="utf-8",
        )
        inventory = backup_source_inventory()
        analysis = analyze_backup_scope(db, inventory)
        manifest = {
            "app": settings.app_name,
            "created_at": now_local.isoformat(),
            "database": "database.json",
            "database_format": "platform-json-v1",
            "uploads": False,
            "source_recovery": "Git 项目按仓库地址、分支和提交重新拉取；上传项目需由用户重新上传原包。",
            "excluded_directories": sorted(BACKUP_EXCLUDED_DIRS),
            "ai_analysis": analysis,
            "encryption_key_fingerprint": encryption_key_fingerprint(),
            "note": "敏感字段保持数据库中的加密状态；恢复时必须使用原 ENCRYPTION_KEY。",
        }
        manifest_path = temp_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        with tarfile.open(target, "w:gz") as archive:
            archive.add(dump_file, arcname="database.json")
            archive.add(manifest_path, arcname="manifest.json")
        retention = load_backup_config()["retention"]
        for old in backup_items()[retention:]:
            (root / old["name"]).unlink(missing_ok=True)
        audit(db, user, "create_backup", "system", detail=target.name)
        db.commit()
        config = load_backup_config()
        config["last_analysis"] = analysis
        save_backup_config(config)
        return {"ok": True, "item": next(x for x in backup_items() if x["name"] == target.name)}
    except HTTPException:
        raise
    except Exception as exc:
        target.unlink(missing_ok=True)
        raise HTTPException(502, f"备份创建失败：{exc}") from exc
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
        _backup_lock.release()


def _backup_payload(upload: UploadFile) -> tuple[dict, dict]:
    """Read the two expected members without ever extracting an upload."""
    try:
        with tarfile.open(fileobj=upload.file, mode="r:gz") as archive:
            manifest_member = archive.getmember("manifest.json")
            manifest_file = archive.extractfile(manifest_member)
            manifest = json.loads(manifest_file.read().decode("utf-8")) if manifest_file else None
            database_name = str(manifest.get("database") or "database.json")
            if database_name != "database.json":
                raise HTTPException(400, "备份格式不受支持")
            database_member = archive.getmember(database_name)
            database_file = archive.extractfile(database_member)
            database = json.loads(database_file.read().decode("utf-8")) if database_file else None
    except (tarfile.TarError, KeyError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, "备份文件无效：需要包含平台数据库和 manifest.json") from exc
    if not isinstance(manifest, dict) or not isinstance(database, dict):
        raise HTTPException(400, "备份文件内容不正确")
    return manifest, database


def _restore_value(column, value):
    if value is None:
        return None
    if isinstance(column.type, DateTime) and isinstance(value, str):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    if isinstance(column.type, SqlEnum) and column.type.enum_class and isinstance(value, str):
        return column.type.enum_class(value)
    return value


def _restore_database(db: Session, payload: dict) -> list[str]:
    tables = list(Base.metadata.sorted_tables)
    expected = {table.name for table in tables}
    unknown = set(payload) - expected
    if unknown:
        raise HTTPException(400, "备份来自不兼容的平台版本")
    for table in reversed(tables):
        db.execute(table.delete())
    for table in tables:
        rows = payload.get(table.name, [])
        if not isinstance(rows, list):
            raise HTTPException(400, f"备份中的 {table.name} 格式不正确")
        if rows:
            normalized = [{
                key: _restore_value(table.c[key], value)
                for key, value in row.items() if key in table.c
            } for row in rows if isinstance(row, dict)]
            if len(normalized) != len(rows):
                raise HTTPException(400, f"备份中的 {table.name} 包含无效记录")
            db.execute(table.insert(), normalized)
    _mark_restored_sources(db)
    return _mark_restored_runtime(db)


def _mark_restored_sources(db: Session) -> None:
    """Invalidate only analysis results whose local source tree is absent."""
    def has_source_files(path: Path) -> bool:
        # A restored host can retain empty mount/cache directories.  They are
        # not source code and must not keep an old analysis result usable.
        try:
            return path.is_dir() and any(path.iterdir())
        except OSError:
            return False

    for project in db.scalars(select(Project)).all():
        candidates = []
        if project.source_path:
            candidates.append(Path(project.source_path))
        if project.source_type == SourceType.git:
            candidates.append(Path(settings.build_data_root) / "builder" / "projects" / project.slug / "source-cache")
        if any(has_source_files(path) for path in candidates):
            continue
        project.source_path = None
        summary = (
            "恢复后未找到本机 Git 源码缓存；请重新拉取并分析后再发布。"
            if project.source_type == SourceType.git
            else "恢复包不包含上传源码；请重新上传源码并分析后再发布。"
        )
        project.integration_analysis_json = json.dumps({
            "status": "source_missing", "phase": "source_missing", "progress": 0,
            "summary": summary, "restored": True,
        }, ensure_ascii=False)


def _mark_restored_runtime(db: Session) -> list[str]:
    """Stop only stale records, then let the async probe restore real ones."""
    # A queued pipeline cannot safely resume after restoring a database.
    for deployment in db.scalars(select(Deployment).where(
        Deployment.status.in_([DeployStatus.queued, DeployStatus.running])
    )).all():
        deployment.status = DeployStatus.stopped
        deployment.error = "平台从备份恢复，中断的发布任务不会自动继续。"
    deployments = db.scalars(select(Deployment).where(
        Deployment.status == DeployStatus.success
    ).order_by(Deployment.project_id, Deployment.created_at.desc())).all()
    seen_projects: set[str] = set()
    reconcile_ids: list[str] = []
    for deployment in deployments:
        if deployment.project_id in seen_projects:
            continue
        seen_projects.add(deployment.project_id)
        deployment.status = DeployStatus.stopped
        deployment.error = "平台从备份恢复，正在核验节点实际运行状态。"
        reconcile_ids.append(deployment.id)
    return reconcile_ids


def _reconcile_restored_runtime(deployment_ids: list[str]) -> None:
    """Bring only genuinely live applications back to the running display."""
    with SessionLocal() as db:
        for deployment_id in deployment_ids:
            deployment = db.get(Deployment, deployment_id)
            if not deployment:
                continue
            try:
                # Runtime discovery intentionally ignores stopped history.
                # Temporarily mark this restored candidate live only while
                # probing, then retain it only when Docker has real ready app
                # containers for the release.
                deployment.status = DeployStatus.success
                db.flush()
                snapshot = runtime_snapshot(deployment, db, force=True)
                if snapshot.get("ready_application_instances", 0) > 0:
                    deployment.status = DeployStatus.success
                    deployment.error = None
                else:
                    deployment.status = DeployStatus.stopped
                    deployment.error = "平台从备份恢复，节点上未发现运行中的应用。"
            except Exception:
                deployment.status = DeployStatus.stopped
                deployment.error = "平台从备份恢复，暂时无法连接原节点核验应用状态。"
        db.commit()


@router.post("/api/settings/backups/restore")
def restore_backup(
    archive: UploadFile = File(...),
    confirmation: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require(Role.admin)),
):
    if confirmation != "恢复平台":
        raise HTTPException(400, "请输入“恢复平台”以确认恢复")
    if not (archive.filename or "").endswith(".tar.gz"):
        raise HTTPException(400, "请选择平台备份 .tar.gz 文件")
    if not _restore_lock.acquire(blocking=False):
        raise HTTPException(409, "已有恢复任务正在执行")
    try:
        active = db.scalar(select(Deployment.id).where(Deployment.status.in_([DeployStatus.queued, DeployStatus.running])))
        if active:
            raise HTTPException(409, "当前有发布任务正在运行，完成或停止后才能恢复平台备份")
        manifest, payload = _backup_payload(archive)
        _validate_backup_encryption(manifest, payload)
        # Keep a recoverable checkpoint before any destructive database work.
        perform_backup(db, user)
        db.rollback()
        reconcile_ids = _restore_database(db, payload)
        audit(db, db.get(User, user.id), "restore_backup", "system", detail=str(manifest.get("created_at") or ""))
        db.commit()
        threading.Thread(
            target=_reconcile_restored_runtime,
            args=(reconcile_ids,),
            daemon=True,
            name="backup-runtime-reconcile",
        ).start()
        return {
            "ok": True,
            "message": "平台数据已恢复。不会额外启动项目；原本运行的容器会保留，并按真实状态核验。",
        }
    except HTTPException:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        raise HTTPException(502, f"恢复失败，当前数据未被替换：{exc}") from exc
    finally:
        _restore_lock.release()


def backup_scheduler_loop() -> None:
    global _last_audit_cleanup_date
    while True:
        try:
            config = load_backup_config()
            now_local = datetime.now(BACKUP_TIMEZONE)
            cleanup_date = now_local.strftime("%Y-%m-%d")
            if _last_audit_cleanup_date != cleanup_date:
                with SessionLocal() as db:
                    cleanup_audit_logs(db)
                _last_audit_cleanup_date = cleanup_date
            if (
                config["enabled"]
                and now_local.strftime("%H:%M") == config["time"]
                and config.get("last_run_date") != now_local.strftime("%Y-%m-%d")
            ):
                with SessionLocal() as db:
                    perform_backup(db)
                config = load_backup_config()
                config["last_run_date"] = now_local.strftime("%Y-%m-%d")
                save_backup_config(config)
        except Exception:
            # Keep the scheduler alive. Operational visibility is provided by
            # the backup list and the next successful run date.
            pass
        time.sleep(30)


def start_backup_scheduler() -> None:
    global _backup_scheduler_started
    if not _backup_scheduler_started:
        _backup_scheduler_started = True
        threading.Thread(target=backup_scheduler_loop, daemon=True, name="backup-scheduler").start()


@router.get("/api/settings/backups")
def list_backups(_: User = Depends(require(Role.admin))):
    config = load_backup_config()
    usage = shutil.disk_usage(settings.backup_root)
    return {
        "items": backup_items(),
        "retention": config["retention"],
        "schedule": config,
        "disk_free": usage.free,
    }


@router.put("/api/settings/backups/schedule")
def update_backup_schedule(
    body: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require(Role.admin)),
):
    enabled = bool(body.get("enabled", False))
    backup_time = str(body.get("time", "02:00"))
    retention = int(body.get("retention", 10))
    if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", backup_time):
        raise HTTPException(400, "每日备份时间格式不正确")
    if retention < 1 or retention > 100:
        raise HTTPException(400, "备份保留数量应在 1 到 100 之间")
    config = load_backup_config()
    config.update({"enabled": enabled, "time": backup_time, "retention": retention})
    save_backup_config(config)
    for old in backup_items()[retention:]:
        (Path(settings.backup_root) / old["name"]).unlink(missing_ok=True)
    audit(
        db,
        user,
        "update_backup_schedule",
        "system",
        detail=json.dumps({"enabled": enabled, "time": backup_time, "retention": retention}, ensure_ascii=False),
    )
    db.commit()
    return {"ok": True, "schedule": config}


@router.post("/api/settings/backups")
def create_backup(db: Session = Depends(get_db), user: User = Depends(require(Role.admin))):
    return perform_backup(db, user)


@router.get("/api/settings/backups/{name}/download")
def download_backup(name: str, _: User = Depends(require(Role.admin))):
    if not re.fullmatch(r"yunzhou-backup-\d{8}-\d{6}\.tar\.gz", name):
        raise HTTPException(400, "备份文件名不正确")
    path = Path(settings.backup_root) / name
    if not path.exists():
        raise HTTPException(404, "备份不存在")
    return FileResponse(path, filename=name, media_type="application/gzip")


@router.delete("/api/settings/backups/{name}")
def delete_backup(
    name: str,
    db: Session = Depends(get_db),
    user: User = Depends(require(Role.admin)),
):
    if not re.fullmatch(r"yunzhou-backup-\d{8}-\d{6}\.tar\.gz", name):
        raise HTTPException(400, "备份文件名不正确")
    path = Path(settings.backup_root) / name
    if not path.exists():
        raise HTTPException(404, "备份不存在")
    path.unlink()
    audit(db, user, "delete_backup", "system", detail=name)
    db.commit()
    return {"ok": True}
