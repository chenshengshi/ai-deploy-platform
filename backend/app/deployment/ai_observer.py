"""Small, process-local guard for non-blocking AI deployment commentary."""

from __future__ import annotations

import threading
import time


_lock = threading.Lock()
_last_claimed: dict[tuple[str, str], float] = {}


def claim_checkpoint(deployment_id: str, stage: str, *, cooldown_seconds: int = 60) -> bool:
    """Allow at most one optional AI observation per deployment stage window.

    Deployment execution and verification must never depend on this observer.
    Collapsing repeated probes prevents access checks from creating an AI burst.
    """
    now = time.monotonic()
    key = (deployment_id, stage)
    with _lock:
        previous = _last_claimed.get(key)
        if previous is not None and now - previous < cooldown_seconds:
            return False
        _last_claimed[key] = now
        cutoff = now - max(cooldown_seconds * 4, 300)
        for stale_key, stamp in list(_last_claimed.items()):
            if stamp < cutoff:
                _last_claimed.pop(stale_key, None)
    return True
