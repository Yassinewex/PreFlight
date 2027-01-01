"""A small local web UI for BreachGate.

`python -m breachgate serve` starts it. You open it in a browser, type a site you own
or are authorized to test, tick the authorization box, and read the verdict, the
findings and the fixes on the page — no terminal needed.

The page is static (breachgate/web/index.html); the only endpoint, POST /api/scan,
runs the same engine the CLI uses. The authorization gate is unchanged: a non-local
target is refused unless the box is ticked (which maps to --i-am-authorized).
"""
from __future__ import annotations

from pathlib import Path

from .authz import NotAuthorized, ensure_authorized, normalize_target
from .http import RequestsFetcher
from .report import render
from .scan import run

_INDEX = Path(__file__).parent / "web" / "index.html"


def create_web_app():
    from flask import Flask, jsonify, request

    app = Flask(__name__)

    @app.get("/")
    def index():
        return _INDEX.read_text(encoding="utf-8")

    @app.post("/api/scan")
    def scan():
        data = request.get_json(silent=True) or {}
        raw = (data.get("url") or "").strip()
        if not raw:
            return jsonify(error="Enter a URL to scan."), 400

        target = normalize_target(raw)
        try:
            ensure_authorized(target, bool(data.get("authorized")))
        except NotAuthorized as e:
            return jsonify(error=str(e)), 403

        auth: dict = {}
        cookie = (data.get("cookie") or "").strip()
        bearer = (data.get("bearer") or "").strip()
        if cookie:
            auth["cookies"] = [cookie]       # scan as a logged-in user
        if bearer:
            auth["bearer"] = bearer
        try:
            report = run(RequestsFetcher(target, auth=auth or None), target=target)
        except Exception as e:  # a connection the scanner could not complete
            return jsonify(error=f"Could not scan {target}: {e}"), 502

        payload = report.to_dict()
        payload["report_html"] = render(report)   # a full, downloadable report of findings + fixes
        return jsonify(payload)

    return app


def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    app = create_web_app()
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"WARNING: binding to {host} exposes /api/scan on your network — anyone who can\n"
            "         reach it could drive scans through this machine. Keep BreachGate on\n"
            "         localhost unless you understand the risk."
        )
    print(f"BreachGate UI → http://{host}:{port}  (Ctrl+C to stop)")
    app.run(host=host, port=port)
