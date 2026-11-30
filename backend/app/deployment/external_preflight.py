"""Shared external-service validation used before creating any release."""

import re
import shlex

from fastapi import HTTPException

from ..deployer import effective_project_environment, environment_values
from ..models import Node, Project
from ..ssh import SSHNode
from .integration_environment import external_integration_preflight


def validate_external_integrations_for_deploy(project: Project, node: Node) -> None:
    """Reject incomplete or unreachable external services before queue/build."""
    effective_env = effective_project_environment(project)
    errors = external_integration_preflight(project, effective_env)
    if errors:
        raise HTTPException(409, "；".join(errors))
    values = environment_values(effective_env)
    checks = []
    for service, default_port in (("MYSQL", "3306"), ("REDIS", "6379")):
        if values.get(f"YUNZHOU_{service}_MODE", "managed").lower() != "external":
            continue
        host = values.get(f"YUNZHOU_{service}_HOST", "").strip()
        port = values.get(f"YUNZHOU_{service}_PORT", default_port).strip()
        if not re.fullmatch(r"[A-Za-z0-9._:-]+", host) or not port.isdigit() or not (1 <= int(port) <= 65535):
            raise HTTPException(409, f"外接 {service.title()} 地址或端口格式不正确")
        checks.append((service.title(), host, port))
    if not checks:
        return
    with SSHNode(node) as ssh:
        for service, host, port in checks:
            command = f"exec 3<>/dev/tcp/{host}/{port}"
            code, _ = ssh.run("timeout 5 bash -c " + shlex.quote(command), timeout=10)
            if code:
                raise HTTPException(409, f"部署服务器无法连接外接 {service}：{host}:{port}，请检查地址、防火墙和监听范围")
