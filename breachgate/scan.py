"""Run the checks against a target, then decide: ship or don't.

The verdict is simple and strict — anything critical or high blocks a launch —
because the whole point is to catch those before the app is on the internet.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import checks as _checks  # noqa: F401  (import registers the checks)
from .checks import REGISTRY
from .model import SEVERITIES, Finding

WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}
BLOCK_ON = ("critical", "high")
SEVERITY_ORDER = ("critical", "high", "medium", "low")


def fail_on_for(level: str) -> tuple:
    """Severities at or above `level` — what `--fail-on <level>` blocks on."""
    return SEVERITY_ORDER[: SEVERITY_ORDER.index(level) + 1]


@dataclass
class Report:
    target: str
    findings: list[Finding] = field(default_factory=list)
    skipped: dict = field(default_factory=dict)
    ran: int = 0
    ran_ids: list[str] = field(default_factory=list)
    fail_on: tuple = BLOCK_ON            # severities that block the ship verdict
    accepted: set = field(default_factory=set)  # check ids accepted via a baseline (do not block)
    surface: list = field(default_factory=list)  # routes discovered by the crawler (if run)

    @property
    def flagged_ids(self) -> set[str]:
        return {f.check for f in self.findings}

    @property
    def clean_ids(self) -> list[str]:
        return [c for c in self.ran_ids if c not in self.flagged_ids]

    def counts(self) -> dict:
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] += 1
        return c

    @property
    def blocking(self) -> list[Finding]:
        return [f for f in self.findings
                if f.severity in self.fail_on and f.check not in self.accepted]

    @property
    def verdict(self) -> str:
        return "SHIP" if not self.blocking else "BLOCK"

    @property
    def score(self) -> int:
        return max(0, 100 - sum(WEIGHT.get(f.severity, 0) for f in self.findings))

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "verdict": self.verdict,
            "score": self.score,
            "checks_run": self.ran,
            "checks_run_ids": self.ran_ids,
            "clean_checks": self.clean_ids,
            "blocking": len(self.blocking),
            "fail_on": list(self.fail_on),
            "accepted": sorted(self.accepted),
            "surface": self.surface,
            "counts": self.counts(),
            "findings": [
                {"check": f.check, "title": f.title, "severity": f.severity,
                 "where": f.where, "evidence": f.evidence, "owasp": f.owasp, "fix": f.fix}
                for f in self.findings
            ],
            "skipped": self.skipped,
        }


def run(fetcher, target: str = "", only: list[str] | None = None, skip: list[str] | None = None,
        fail_on: tuple = BLOCK_ON, accepted: set | None = None,
        crawl: bool = False, max_pages: int = 25) -> Report:
    findings: list[Finding] = []
    skipped: dict = {}
    ran_ids: list[str] = []
    for cid, fn in REGISTRY.items():
        if only and cid not in only:
            continue
        if skip and cid in skip:
            continue
        ran_ids.append(cid)
        result = fn(fetcher)
        if result.skipped:
            skipped[cid] = result.skipped
        findings += result.findings

    surface: list[str] = []
    if crawl:
        from .crawl import discover, passive_findings
        surface = discover(fetcher, max_pages=max_pages)
        seen = {(f.check, f.where) for f in findings}
        for page in surface:
            for fnd in passive_findings(fetcher, page):
                key = (fnd.check, fnd.where)
                if key not in seen:
                    seen.add(key)
                    findings.append(fnd)

    findings.sort(key=lambda f: f.sort_key())
    return Report(target=target or getattr(fetcher, "base_url", ""), findings=findings,
                  skipped=skipped, ran=len(ran_ids), ran_ids=ran_ids,
                  fail_on=tuple(fail_on), accepted=set(accepted or ()), surface=surface)
