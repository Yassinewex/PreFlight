"""The authorization gate. BreachGate is for testing your *own* app before you ship it.

Scanning a system you do not own or have written permission to test is illegal in
most places. So a target that is not local is refused unless the caller states, with
a flag, that they are authorized to test it.
"""
from __future__ import annotations

from urllib.parse import urlparse

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
LOCAL_SUFFIXES = (".local", ".localhost", ".test")


def _host_is_local(host: str) -> bool:
    host = host.lower()
    return host in LOCAL_HOSTS or host.endswith(LOCAL_SUFFIXES)


def normalize_target(target: str) -> str:
    """Let the user pass a bare host ("shop.example.com") or a full URL. A scheme-less
    host gets https:// (http:// when it looks local), so `scan shop.example.com` works."""
    target = target.strip()
    if "://" in target:
        return target
    host = target.split("/", 1)[0].split(":", 1)[0]
    return ("http://" if _host_is_local(host) else "https://") + target


def is_local(target: str) -> bool:
    host = urlparse(target if "://" in target else "//" + target, scheme="http").hostname or ""
    return _host_is_local(host)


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
