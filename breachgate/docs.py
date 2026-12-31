"""Write the files made from a demo scan: the check catalog and a sample result.
`python -m breachgate build` regenerates them; the tests check they are current."""
from __future__ import annotations

import json
from pathlib import Path

from .http import ClientFetcher
from .scan import BLOCK_ON, Report, run

ROOT = Path(__file__).resolve().parent.parent


def demo_report(hardened: bool = False) -> Report:
    from targetapp.vulnerable_shop import create_app
    app = create_app(hardened=hardened)
    return run(ClientFetcher(app.test_client()), target="http://demo.local (bundled vulnerable app)")


def checks_md() -> str:
    r = demo_report(hardened=False)  # every check fires on the vulnerable demo
    out = [
        "# The checks",
        "",
        "BreachGate runs these against your app, each one a light, non-destructive probe.",
        "A finding at **critical** or **high** blocks the ship verdict.",
        "",
        f"**{r.ran} checks.** Below is what each found on the bundled vulnerable demo app.",
        "",
        "| Check | Severity | Proven at | OWASP | Fix |",
        "|---|---|---|---|---|",
    ]
    for f in r.findings:
        out.append(f"| `{f.check}` | {f.severity} | `{f.where}` | {f.owasp} | {f.fix} |")
    out.append("")
    out.append(f"> Blocking severities: {', '.join(BLOCK_ON)}.")
    return "\n".join(out) + "\n"


def sample_json() -> str:
    return json.dumps(demo_report(hardened=False).to_dict(), indent=2) + "\n"


def build(root: Path = ROOT) -> list[str]:
    writes = {
        root / "docs" / "CHECKS.md": checks_md(),
        root / "samples" / "demo.json": sample_json(),
    }
    changed = []
    for p, text in writes.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        if (p.read_text(encoding="utf-8") if p.exists() else None) != text:
            p.write_text(text, encoding="utf-8", newline="\n")
            changed.append(p.name)
    return changed
