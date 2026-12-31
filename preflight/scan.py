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


@dataclass
class Report:
    target: str
    findings: list[Finding] = field(default_factory=list)
    skipped: dict = field(default_factory=dict)
    ran: int = 0

    def counts(self) -> dict:
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] += 1
        return c

    @property
    def blocking(self) -> list[Finding]:
        return [f for f in self.findings if f.severity in BLOCK_ON]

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
            "blocking": len(self.blocking),
            "counts": self.counts(),
            "findings": [
                {"check": f.check, "title": f.title, "severity": f.severity,
                 "where": f.where, "evidence": f.evidence, "owasp": f.owasp, "fix": f.fix}
                for f in self.findings
            ],
            "skipped": self.skipped,
        }


def run(fetcher, target: str = "", only: list[str] | None = None) -> Report:
    findings: list[Finding] = []
    skipped: dict = {}
    ran = 0
    for cid, fn in REGISTRY.items():
        if only and cid not in only:
            continue
        ran += 1
        result = fn(fetcher)
        if result.skipped:
            skipped[cid] = result.skipped
        findings += result.findings
    findings.sort(key=lambda f: f.sort_key())
    return Report(target=target or getattr(fetcher, "base_url", ""), findings=findings,
                  skipped=skipped, ran=ran)
