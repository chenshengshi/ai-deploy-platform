"""Read-only recovery analysis for historical releases."""

import json
import shlex

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..ai import deployment_followup
from ..auth import current_user
from ..database import get_db
from ..models import Deployment, Node, Project, SourceType, User
from ..ssh import SSHNode
from ..deployer import project_directory
from .view_service import make_deployment_plan

router = APIRouter()


@router.get("/api/deployments/{item_id}/recovery-analysis")
def deployment_recovery_analysis(item_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    item = db.get(Deployment, item_id)
    if not item:
        raise HTTPException(404, "部署不存在")
    project, node = db.get(Project, item.project_id), db.get(Node, item.node_id)
    if not project or not node:
        raise HTTPException(409, "项目或部署服务器不存在")
    release_dir = f"{node.work_dir.rstrip('/')}/{project_directory(project)}/{item.release}" if item.release else ""
    legacy_dir = f"{node.work_dir.rstrip('/')}/{project.slug}/{item.release}" if item.release else ""
    with SSHNode(node) as ssh:
        _, resolved = ssh.run(
            f"if [ -d {shlex.quote(release_dir)} ]; then printf %s {shlex.quote(release_dir)}; "
            f"elif [ -d {shlex.quote(legacy_dir)} ]; then printf %s {shlex.quote(legacy_dir)}; fi"
        )
        actual_dir = resolved.strip()
        compose_file = ""
        if actual_dir:
            _, compose_file = ssh.run(
                f"cd {shlex.quote(actual_dir)} && for f in .yunzhou.ai.compose.yml .yunzhou.compose.yml compose.yml compose.yaml docker-compose.yml docker-compose.yaml; "
                "do [ -f \"$f\" ] && printf %s \"$f\" && break; done"
            )
        image_exists = bool(item.image_name and ssh.run(f"docker image inspect {shlex.quote(item.image_name)} >/dev/null 2>&1")[0] == 0)
        _, volume_output = ssh.run(f"docker volume ls -q --filter label=com.docker.compose.project={shlex.quote('yz-' + project.slug)}")
    is_compose = not bool(item.image_name)
    recoverable = bool(actual_dir and (compose_file.strip() if is_compose else image_exists))
    missing = []
    if not actual_dir:
        missing.append("原发布目录")
    if is_compose and not compose_file.strip():
        missing.append("Compose 配置")
    if not is_compose and not image_exists:
        missing.append("应用镜像")
    plan = make_deployment_plan(project, node, db)
    evidence = {"release_dir": actual_dir or None, "compose_file": compose_file.strip() or None, "image": item.image_name, "image_exists": image_exists, "volumes": [value for value in volume_output.splitlines() if value.strip()], "missing": missing}
    summary = "原版本文件完整，可以直接启用服务。" if recoverable else f"原版本不可直接恢复：{'、'.join(missing)}缺失。"
    advice = "确认后直接启动原容器。" if recoverable else "需要从项目源重新拉取、分析、构建并部署；固定 Service、域名和副本设置继续沿用。"
    diagnostic_detail = ""
    try:
        ai_result = deployment_followup(db, item, project, node, "恢复前检查", json.dumps(evidence, ensure_ascii=False))
        diagnostic_detail = "\n\n".join(str(value) for value in (ai_result.get("summary"), ai_result.get("advice")) if value)
    except Exception:
        pass
    return {"recoverable": recoverable, "summary": summary, "advice": advice, "diagnostic_detail": diagnostic_detail, "evidence": evidence, "rebuild_plan": {"source": "Git 仓库" if project.source_type == SourceType.git else "已上传源码", "node": node.name, "build_mode": plan.get("build_mode"), "service_entry": item.access_url, "replicas": max(1, int(project.replica_count or 1)) if project.load_balance_enabled else 1, "steps": ["重新获取源码", "AI 分析项目与依赖", "重新构建应用", "恢复 Service 后端", "验证访问"]}}
