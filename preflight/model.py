"""The finding each check produces, and the scale they share."""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_INDEX = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Finding:
    check: str          # the check id, e.g. "sql-injection"
    title: str
    severity: str       # one of SEVERITIES
    where: str          # the request that proved it, e.g. "POST /login"
    evidence: str       # what came back that gives it away
    owasp: str          # OWASP Top 10 (2021) class
    fix: str            # one line: how to close it

    def sort_key(self) -> tuple:
        return (SEV_INDEX.get(self.severity, 99), self.check)


@dataclass
class CheckResult:
    """What one check returns: any findings, plus whether it could run at all."""
    findings: list[Finding] = field(default_factory=list)
    skipped: str | None = None  # a reason, when the target had nothing to test
