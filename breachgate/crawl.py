"""A small, polite crawler so BreachGate can test more than one page.

`discover()` follows same-origin links from a start page (breadth-first, capped) and
returns the routes it found. `passive_findings()` re-runs the page-level checks the
scanner already has — security headers, exposed secrets, missing SRI, version
disclosure, insecure cookies, clickjacking, outdated components — against each
discovered page, so a flaw on `/checkout` or `/admin` is caught, not just on `/`.

It reuses the real check functions (one source of truth); it only points them at a
different page and relabels where the finding was proven.
"""
from __future__ import annotations

import re
from dataclasses import replace
from urllib.parse import urlsplit

from .model import Finding

# Checks that look at a single fetched page (they probe "/"); safe to re-run per page.
PASSIVE = ("security-headers", "exposed-secret", "missing-sri", "version-disclosure",
           "insecure-cookie", "clickjacking", "outdated-component")

_LINK = re.compile(r"""(?:href|action)\s*=\s*["']([^"']+)["']""", re.I)


def _same_origin_path(raw: str, base_host: str) -> str | None:
    raw = (raw or "").strip()
    if not raw or raw.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
        return None
    sp = urlsplit(raw)
    if sp.scheme and sp.scheme not in ("http", "https"):
        return None
    if sp.netloc and base_host and sp.netloc != base_host:
        return None  # a link to another site
    path = sp.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path  # query and fragment dropped so the same route isn't crawled many times


def discover(fetcher, start: str = "/", max_pages: int = 25) -> list[str]:
    """Return same-origin routes reachable from `start`, breadth-first, capped at max_pages."""
    base_host = urlsplit(getattr(fetcher, "base_url", "") or "").netloc
    seen: set[str] = set()
    order: list[str] = []
    queue: list[str] = [start]
    while queue and len(order) < max_pages:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        try:
            r = fetcher.get(path)
        except Exception:  # noqa: BLE001  (an unreachable link just isn't crawled)
            continue
        order.append(path)
        for raw in _LINK.findall(r.text or ""):
            p = _same_origin_path(raw, base_host)
            if p and p not in seen and p not in queue:
                queue.append(p)
    return order


class _PageView:
    """Wraps a fetcher so a check's request for '/' lands on a specific discovered page."""

    def __init__(self, fetcher, page: str):
        self.f = fetcher
        self.page = page
        self.base_url = getattr(fetcher, "base_url", "")

    def get(self, path, params=None, headers=None, allow_redirects=False):
        return self.f.get(self.page if path == "/" else path, params=params,
                           headers=headers, allow_redirects=allow_redirects)

    def post(self, *a, **k):
        return self.f.post(*a, **k)

    def req(self, *a, **k):
        return self.f.req(*a, **k)


def passive_findings(fetcher, page: str) -> list[Finding]:
    """Run the page-level checks against one page, labelled with that page's path."""
    from .checks import REGISTRY
    view = _PageView(fetcher, page)
    out: list[Finding] = []
    for cid in PASSIVE:
        for fnd in REGISTRY[cid](view).findings:
            where = fnd.where if page == "/" else fnd.where.replace("GET /", f"GET {page}", 1)
            out.append(replace(fnd, where=where))
    return out
