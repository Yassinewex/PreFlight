"""Command line for BreachGate — test your own app like a hacker before you ship it.

  python -m breachgate demo [--hardened] [--format table|json] [--report out.html]
        Scan the bundled vulnerable demo app (no network). --hardened scans the fixed one.

  python -m breachgate scan <url> [--i-am-authorized] [--only a,b] [--format] [--report]
        Scan a running app. Non-local targets need --i-am-authorized.

  python -m breachgate serve [--port 8000] [--host 127.0.0.1]
        Start the web UI: type a target in the browser and read the verdict + fixes.

  python -m breachgate checks     List the checks.
  python -m breachgate build      Rewrite docs/CHECKS.md and the sample result.

`demo` and `scan` exit 1 when the verdict is DON'T SHIP, so they gate a pipeline.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .authz import NotAuthorized, ensure_authorized, normalize_target
from .checks import REGISTRY
from .docs import build as build_docs
from .http import ClientFetcher, RequestsFetcher
from .model import SEVERITIES
from .report import render, to_sarif
from .scan import Report, fail_on_for, run


def _print_table(r: Report) -> None:
    if r.surface:
        print(f"Crawled {len(r.surface)} pages: {', '.join(r.surface)}\n")
    for f in r.findings:
        print(f"  {f.severity:8} {f.check:22} {f.where}")
    c = r.counts()
    tag = "✓ SHIP" if r.verdict == "SHIP" else "✗ DON'T SHIP"
    print(f"\n{tag} — score {r.score}/100 — "
          + ", ".join(f"{c[s]} {s}" for s in SEVERITIES if c[s] or s in ("critical", "high"))
          + f"  ({r.ran} checks, {len(r.blocking)} blocking)")


def _emit(r: Report, fmt: str, report_path: str | None) -> None:
    if report_path:
        p = Path(report_path)
        if p.suffix == ".sarif":
            text = json.dumps(to_sarif(r), indent=2)
        elif p.suffix == ".json":
            text = json.dumps(r.to_dict(), indent=2)
        else:
            text = render(r)
        p.write_text(text, encoding="utf-8", newline="\n")
        print(f"Wrote {report_path}")
    if fmt == "json":
        print(json.dumps(r.to_dict(), indent=2))
    elif fmt == "sarif":
        print(json.dumps(to_sarif(r), indent=2))
    else:
        _print_table(r)


def _demo_fetcher(hardened: bool):
    from targetapp.vulnerable_shop import create_app
    return ClientFetcher(create_app(hardened=hardened).test_client())


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="breachgate", description="Attack your own web app like a hacker before you ship it.")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo")
    d.add_argument("--hardened", action="store_true")
    d.add_argument("--format", choices=["table", "json", "sarif"], default="table")
    d.add_argument("--report")

    s = sub.add_parser("scan")
    s.add_argument("url", help="a full URL or a bare host, e.g. https://shop.example.com or shop.example.com")
    s.add_argument("--i-am-authorized", action="store_true", dest="authorized",
                   help="confirm you own the target or have written permission to test it (required off localhost)")
    s.add_argument("--only", help="comma-separated check ids")
    s.add_argument("--skip", help="comma-separated check ids to skip")
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], default="high", dest="fail_on",
                   help="lowest severity that blocks the ship verdict (default: high)")
    s.add_argument("--baseline", help="JSON file: a list of check ids to accept so they don't block")
    s.add_argument("--write-baseline", dest="write_baseline", metavar="FILE",
                   help="write this scan's finding ids to FILE, to reuse later with --baseline")
    s.add_argument("--cookie", action="append", metavar="NAME=VALUE",
                   help="send a session cookie, repeatable — scan as a logged-in user")
    s.add_argument("--bearer", help="send Authorization: Bearer <token> on every request")
    s.add_argument("--header", action="append", metavar="NAME:VALUE", help="send an extra header, repeatable")
    s.add_argument("--login-url", dest="login_url", help="path to POST credentials to before scanning, e.g. /login")
    s.add_argument("--login-data", dest="login_data", help="form body for --login-url, e.g. 'user=a&pass=b'")
    s.add_argument("--crawl", action="store_true",
                   help="discover linked pages and test each one, not just the entry page")
    s.add_argument("--max-pages", type=int, default=25, dest="max_pages",
                   help="when crawling, visit at most this many pages (default 25)")
    s.add_argument("--format", choices=["table", "json", "sarif"], default="table")
    s.add_argument("--report")

    w = sub.add_parser("serve")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8000)

    sub.add_parser("checks")
    sub.add_parser("build")
    args = p.parse_args(argv)

    if args.cmd == "checks":
        for cid in REGISTRY:
            print(" ", cid)
        print(f"\n{len(REGISTRY)} checks.")
        return 0

    if args.cmd == "build":
        changed = build_docs()
        print("Updated: " + (", ".join(changed) if changed else "nothing to change"))
        return 0

    if args.cmd == "serve":
        from .web import serve
        serve(host=args.host, port=args.port)
        return 0

    if args.cmd == "demo":
        r = run(_demo_fetcher(args.hardened), target="bundled demo app"
                + (" (hardened)" if args.hardened else " (vulnerable)"))
        _emit(r, args.format, args.report)
        return 0 if r.verdict == "SHIP" else 1

    if args.cmd == "scan":
        url = normalize_target(args.url)   # accept a bare host or a full URL
        try:
            ensure_authorized(url, args.authorized)
        except NotAuthorized as e:
            print(str(e), file=sys.stderr)
            return 2
        only = [x.strip() for x in args.only.split(",")] if args.only else None
        skip = [x.strip() for x in args.skip.split(",")] if args.skip else None
        accepted = set(json.loads(Path(args.baseline).read_text(encoding="utf-8"))) if args.baseline else None
        auth = {"cookies": args.cookie or [], "headers": args.header or [], "bearer": args.bearer}
        fetcher = RequestsFetcher(url, auth=auth)
        if args.login_url:
            from urllib.parse import parse_qsl
            fetcher.login(args.login_url, dict(parse_qsl(args.login_data or "")))
        r = run(fetcher, target=url, only=only, skip=skip,
                fail_on=fail_on_for(args.fail_on), accepted=accepted,
                crawl=args.crawl, max_pages=args.max_pages)
        if args.write_baseline:
            ids = sorted({f.check for f in r.findings})
            Path(args.write_baseline).write_text(json.dumps(ids, indent=2), encoding="utf-8", newline="\n")
            print(f"Wrote baseline of {len(ids)} check id(s) to {args.write_baseline}")
        _emit(r, args.format, args.report)
        return 0 if r.verdict == "SHIP" else 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
