from __future__ import annotations

from ..config import decrypt
from ..models import Project


INTEGRATION_FIELDS = {
    "MYSQL": ("HOST", "PORT", "DATABASE", "USERNAME", "PASSWORD"),
    "POSTGRES": ("HOST", "PORT", "DATABASE", "USERNAME", "PASSWORD"),
    "REDIS": ("HOST", "PORT"),
}

_SOURCE_ALIASES = {
    "MYSQL": {
        "HOST": ("MYSQL_HOST", "DB_HOST", "DATABASE_HOST"),
        "PORT": ("MYSQL_PORT", "DB_PORT", "DATABASE_PORT"),
        "DATABASE": ("MYSQL_DATABASE", "DB_DATABASE", "DB_NAME", "DATABASE_NAME"),
        "USERNAME": ("MYSQL_USERNAME", "MYSQL_USER", "DB_USERNAME", "DB_USER", "DATABASE_USERNAME"),
        "PASSWORD": ("MYSQL_PASSWORD", "DB_PASSWORD", "DATABASE_PASSWORD"),
    },
    "REDIS": {
        "HOST": ("REDIS_HOST", "CACHE_HOST"), "PORT": ("REDIS_PORT", "CACHE_PORT"),
        "DATABASE": ("REDIS_DATABASE", "REDIS_DB", "CACHE_DATABASE"),
        "PASSWORD": ("REDIS_PASSWORD", "CACHE_PASSWORD"),
    },
}


def environment_values(text: str | None) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in (text or "").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def compose_runtime_env(values: dict[str, str], compose_project: str, host_port: int) -> str:
    """Keep platform-selected Compose identity and port authoritative."""
    env = {key: value for key, value in values.items()
           if key not in {"COMPOSE_PROJECT_NAME", "YUNZHOU_HOST_PORT"}}
    env["COMPOSE_PROJECT_NAME"] = compose_project
    env["YUNZHOU_HOST_PORT"] = str(host_port)
    return "".join(f"{key}={value}\n" for key, value in env.items())


def canonical_integration_values(values: dict[str, str]) -> dict[str, str]:
    """Derive platform-only connection aliases from the project's real keys.

    The returned mapping is used only while planning/deploying.  It never
    writes ``YUNZHOU_*`` connection values back into the user's environment.
    """
    result = dict(values)
    for service, fields in _SOURCE_ALIASES.items():
        if result.get(f"YUNZHOU_{service}_MODE", "managed").lower() != "external":
            continue
        for suffix, aliases in fields.items():
            internal = f"YUNZHOU_{service}_{suffix}"
            if result.get(internal):
                continue
            for key in aliases:
                if result.get(key):
                    result[internal] = result[key]
                    break
    return result


def integration_modes(project: Project) -> dict[str, str]:
    """Return normalized platform policy without exposing it as project env."""
    policy = getattr(project, "integration_policy", {}) or {}
    # Compatibility for a queued legacy deployment or a narrow unit-test
    # fixture: honor an old flag until the next configuration save migrates it.
    legacy = environment_values(decrypt(getattr(project, "env_text_encrypted", None)) or "")
    return {
        service: "external" if str(policy.get(service, legacy.get(f"YUNZHOU_{service.upper()}_MODE", "managed"))).lower() == "external" else "managed"
        for service in ("mysql", "redis", "postgres")
    }


def environment_with_integration_policy(project: Project, text: str | None) -> dict[str, str]:
    values = environment_values(text)
    for service, mode in integration_modes(project).items():
        values[f"YUNZHOU_{service.upper()}_MODE"] = mode
    return canonical_integration_values(values)


def effective_project_environment(project: Project) -> str:
    managed_values = environment_values((project.managed_env_text or "").strip())
    user_values = environment_values((decrypt(project.env_text_encrypted) or "").strip())
    merged_values = {**managed_values, **user_values}
    # Platform-managed aliases from an older analysis are never application
    # settings.  Retain them only for an explicitly external integration,
    # where they are freshly derived from the source project's real keys.
    # This prevents an old Redis/MySQL plan from leaking into a later plan
    # that no longer has that dependency.
    for service in ("MYSQL", "REDIS", "POSTGRES"):
        for suffix in INTEGRATION_FIELDS[service]:
            key = f"YUNZHOU_{service}_{suffix}"
            if key in managed_values and key not in user_values:
                merged_values.pop(key, None)
    values = environment_with_integration_policy(project, "\n".join(
        f"{key}={value}" for key, value in merged_values.items()
    ))
    # Integration modes are platform policy, not application configuration.
    # They used to be appended to every generated ``.env`` file, which made
    # a project that only used MySQL look as if it also required PostgreSQL
    # and Redis.  Deployment code obtains the policy from
    # ``integration_modes(project)`` directly; the runtime file should only
    # contain values actually consumed by the project (or an external
    # connection alias that its generated Compose explicitly references).
    for service in ("MYSQL", "REDIS", "POSTGRES"):
        values.pop(f"YUNZHOU_{service}_MODE", None)
    priority = [
        f"YUNZHOU_{service}_{suffix}"
        for service in ("MYSQL", "POSTGRES", "REDIS")
        for suffix in ("HOST", "PORT", "DATABASE", "USERNAME", "PASSWORD")
    ]
    ordered = [key for key in priority if key in values]
    ordered.extend(key for key in values if key not in ordered)
    return "\n".join(f"{key}={values[key]}" for key in ordered)


def external_integration_preflight(project: Project, env_text: str) -> list[str]:
    user_values = environment_with_integration_policy(project, decrypt(project.env_text_encrypted) or "")
    effective = environment_with_integration_policy(project, env_text)
    errors: list[str] = []
    for service, suffixes in INTEGRATION_FIELDS.items():
        if user_values.get(f"YUNZHOU_{service}_MODE", "managed").lower() != "external":
            continue
        missing = [
            f"YUNZHOU_{service}_{suffix}"
            for suffix in suffixes
            if not effective.get(f"YUNZHOU_{service}_{suffix}", "").strip()
        ]
        if missing:
            errors.append(f"外接 {service} 已启用，但保存配置缺少：{'、'.join(missing)}")
    return errors


def store_managed_values(project: Project, values: dict[str, str]) -> list[str]:
    lines = (project.managed_env_text or "").splitlines()
    positions = {
        line.split("=", 1)[0].strip(): index for index, line in enumerate(lines)
        if "=" in line and not line.lstrip().startswith("#")
    }
    changed: list[str] = []
    for key, value in values.items():
        rendered = f"{key}={value}"
        if key in positions:
            if lines[positions[key]] != rendered:
                lines[positions[key]] = rendered
                changed.append(key)
        else:
            lines.append(rendered)
            positions[key] = len(lines) - 1
            changed.append(key)
    if changed:
        project.managed_env_text = "\n".join(lines).strip() + "\n"
    return changed
"""Deployment package component."""

