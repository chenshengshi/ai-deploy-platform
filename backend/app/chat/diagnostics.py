"""Evidence-backed diagnostics used by AI chat and deployment verification."""

from __future__ import annotations

import re
from collections.abc import Callable
from urllib.parse import urljoin, urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Deployment


_BLANK_FRONTEND_TERMS = (
    "空白", "白屏", "打不开", "无法访问", "加载不出来", "页面没内容", "blank page",
)


def is_blank_frontend_request(message: str) -> bool:
    """Whether a message explicitly describes an inaccessible blank frontend."""
    text = str(message or "").lower()
    return any(term in text for term in _BLANK_FRONTEND_TERMS)


def continues_blank_frontend_diagnosis(message: str, history: list[dict] | None) -> bool:
    """Recognise a follow-up such as ``继续排查上面问题``.

    Chat turns are stored separately, but users naturally refer to the active
    issue instead of repeating "页面空白" every time.  Only continue when the
    new turn explicitly asks to investigate a referenced prior issue and the
    recent conversation really contains a blank-page diagnosis.  This keeps a
    generic "上面的问题" from accidentally triggering a deployment probe.
    """
    text = str(message or "").lower()
    refers_to_prior_issue = any(term in text for term in (
        "上面", "刚才", "之前", "前面", "这个问题", "那个问题", "继续", "接着",
    ))
    asks_to_investigate = any(term in text for term in (
        "排查", "检查", "看看", "诊断", "分析", "处理",
    ))
    if not (refers_to_prior_issue and asks_to_investigate):
        return False

    for item in reversed(list(history or [])[-12:]):
        content = str(item.get("content") or "") if isinstance(item, dict) else str(item or "")
        lowered = content.lower()
        if is_blank_frontend_request(content) or any(marker in lowered for marker in (
            "前端开发源码", "生产首页引用", "js/css", "静态资源", "/src/main.",
            "页面运行正常", "前端构建基础路径",
        )):
            return True
    return False


def deployment_from_message_url(
    db: Session,
    message: str,
    can_access_project: Callable[[str], bool],
) -> Deployment | None:
    """Resolve a stored deployment from a public URL pasted into chat."""
    urls = re.findall(r"https?://[^\s，。；;<>]+", str(message or ""), re.I)
    if not urls:
        return None
    deployments = db.scalars(select(Deployment).where(
        Deployment.access_url.is_not(None),
    ).order_by(Deployment.created_at.desc())).all()
    for raw_url in urls:
        # URLs copied from logs are frequently followed by shell quotes or
        # punctuation, e.g. ``http://host:8088':``.  They are evidence, not
        # necessarily a platform access URL, so an invalid port must simply
        # be ignored instead of failing the whole chat request.
        cleaned_url = raw_url.rstrip("/）)]}>\\\"'`.,;:!?，。；：！？、】【」』")
        try:
            requested = urlsplit(cleaned_url)
            requested_port = requested.port or (443 if requested.scheme == "https" else 80)
        except ValueError:
            continue
        for deployment in deployments:
            try:
                stored = urlsplit(deployment.access_url or "")
                stored_port = stored.port or (443 if stored.scheme == "https" else 80)
            except ValueError:
                continue
            if (
                stored.scheme.lower() == requested.scheme.lower()
                and stored.hostname == requested.hostname
                and stored_port == requested_port
                and can_access_project(deployment.project_id)
            ):
                return deployment
    return None


def diagnose_blank_frontend(access_url: str) -> dict | None:
    """Detect deterministic deployment defects behind a rendered blank page.

    A 200 response only proves that a web server is alive.  Two distinct
    release defects need to be separated: a built SPA whose asset base is
    wrong, and a Vite/TSX source tree copied directly into a static server.
    The latter must never be presented as a project "base path" problem.
    """
    if not access_url:
        return None
    try:
        with httpx.Client(timeout=10, follow_redirects=True, trust_env=False) as client:
            page = client.get(access_url.rstrip("/") + "/")
            if page.status_code >= 400 or "html" not in page.headers.get("content-type", "").lower():
                return None
            references = [
                (match.group(1) or match.group(2) or "").strip()
                for match in re.finditer(
                    r"<(?:script|link)[^>]+(?:src|href)\s*=\s*(?:[\"']([^\"']+)[\"']|([^\s>]+))",
                    page.text[:1_000_000],
                    re.I,
                )
            ]
            # A production HTML document must reference generated JS assets,
            # never Vite/TypeScript source files.  nginx may return the .tsx
            # file with 200 (often application/octet-stream), but browsers do
            # not compile it, leaving an apparently healthy blank page.
            source_reference = next((reference for reference in references if (
                urlsplit(reference).path.startswith("/src/")
                or urlsplit(reference).path.endswith((".ts", ".tsx", ".jsx"))
            )), "")
            if source_reference:
                source = client.get(urljoin(access_url.rstrip("/") + "/", source_reference))
                source_path = urlsplit(source_reference).path or source_reference
                return {
                    "kind": "frontend_source_deployed",
                    "summary": "生产首页仍引用 Vite/TypeScript 开发源码，说明运行镜像部署的是源码而不是构建产物；浏览器无法直接执行该入口，因此页面空白。",
                    "scope": "platform",
                    "evidence": [{
                        "reference": source_path,
                        "status": source.status_code,
                        "content_type": source.headers.get("content-type", "").lower() or "未声明",
                        "working_path": "",
                    }],
                }
            failures = []
            for reference in references[:16]:
                path = urlsplit(reference).path
                expected = "javascript" if path.endswith((".js", ".mjs")) else ("css" if path.endswith(".css") else "")
                if not expected:
                    continue
                asset = client.get(urljoin(access_url.rstrip("/") + "/", reference))
                actual_type = asset.headers.get("content-type", "").lower()
                if "text/html" not in actual_type:
                    continue
                working_path = ""
                parts = [part for part in path.split("/") if part]
                if len(parts) >= 3:
                    without_prefix = "/" + "/".join(parts[1:])
                    candidate = client.get(urljoin(access_url.rstrip("/") + "/", without_prefix))
                    if candidate.status_code < 400 and expected in candidate.headers.get("content-type", "").lower():
                        working_path = without_prefix
                failures.append({
                    "reference": path or reference,
                    "status": asset.status_code,
                    "content_type": actual_type or "未声明",
                    "working_path": working_path,
                })
            if not failures:
                return None
            original_parts = [part for part in failures[0]["reference"].split("/") if part]
            return {
                "kind": "frontend_public_base_mismatch",
                "summary": "前端构建基础路径与平台实际发布路径不一致，JS/CSS 请求返回了 HTML 首页，浏览器无法执行前端，因此出现空白页。",
                "scope": "source",
                "prefix": ("/" + original_parts[0]) if failures[0]["working_path"] and original_parts else "",
                "evidence": failures[:3],
            }
    except httpx.HTTPError:
        return None
