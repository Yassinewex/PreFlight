"""The authorization gate. BreachGate is for testing your *own* app before you ship it.

Scanning a system you do not own or have written permission to test is illegal in
most places. So a target that is not local is refused unless the caller states, with
a flag, that they are authorized to test it.
"""
from __future__ import annotations

from urllib.parse import urlparse

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def is_local(target: str) -> bool:
    host = (urlparse(target).hostname or "").lower()
    if host in LOCAL_HOSTS:
        return True
    return host.endswith(".local") or host.endswith(".localhost") or host.endswith(".test")


class NotAuthorized(Exception):
    pass


def ensure_authorized(target: str, authorized: bool) -> None:
    """Allow local targets freely; require an explicit yes for anything else."""
    if is_local(target) or authorized:
        return
    raise NotAuthorized(
        f"Refusing to scan {target}: it is not a local target.\n"
        "Scan only systems you own or have written permission to test.\n"
        "If this is yours, re-run with --i-am-authorized."
    )
