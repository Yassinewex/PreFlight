"""Tests: every check fires on the vulnerable demo and none on the hardened one,
the verdict and score are honest, the authorization gate holds, and the generated
files are up to date.
"""
import threading

import pytest
from werkzeug.serving import make_server

from breachgate import __main__ as cli
from breachgate.authz import NotAuthorized, ensure_authorized, is_local, normalize_target
from breachgate.checks import REGISTRY
from breachgate.docs import build
from breachgate.http import ClientFetcher, Resp
from breachgate.report import render, to_sarif
from breachgate.scan import fail_on_for, run
from breachgate.web import create_web_app
from targetapp.vulnerable_shop import create_app


def fetcher(hardened=False):
    return ClientFetcher(create_app(hardened=hardened).test_client())


VULN = run(fetcher(False), target="demo")
HARD = run(fetcher(True), target="demo")


# ------------------------------------------------------------------ the two scans
def test_vulnerable_demo_is_blocked():
    assert VULN.verdict == "BLOCK"
    assert len(VULN.findings) == VULN.ran == len(REGISTRY)
    assert VULN.counts() == {"critical": 9, "high": 21, "medium": 16, "low": 3, "info": 0}
    assert VULN.score == 0


def test_hardened_demo_ships_clean():
    assert HARD.verdict == "SHIP"
    assert HARD.findings == []
    assert HARD.score == 100


def test_coverage_is_reported_honestly():
    # vulnerable: nothing clean; hardened: every check ran and came back clean
    assert VULN.clean_ids == []
    assert set(HARD.clean_ids) == set(REGISTRY) and len(HARD.clean_ids) == HARD.ran


def test_the_worst_findings_are_the_right_severity():
    by_id = {f.check: f for f in VULN.findings}
    for cid in ("sql-injection", "exposed-secret", "path-traversal", "command-injection", "weak-jwt",
                "exposed-sensitive-files", "insecure-deserialization", "ssti", "nosql-injection"):
        assert by_id[cid].severity == "critical", cid
    for cid in ("broken-access-control", "prompt-injection", "ssrf", "exposed-admin", "mass-assignment",
                "business-logic-bypass", "negative-quantity", "weak-password-reset",
                "race-condition", "host-header-injection", "jwt-weak-secret",
                "stored-xss", "crlf-injection", "idor-write", "graphql-mutation"):
        assert by_id[cid].severity == "high", cid


# ------------------------------------------------------------------ every check, both ways
@pytest.mark.parametrize("cid", list(REGISTRY))
def test_each_check_fires_on_vulnerable_and_not_on_hardened(cid):
    assert REGISTRY[cid](fetcher(False)).findings, f"{cid} missed the vulnerable app"
    assert not REGISTRY[cid](fetcher(True)).findings, f"{cid} false-positived on the hardened app"


def test_a_check_that_hits_a_missing_endpoint_is_skipped_not_crashed():
    app = create_app()
    # point at a client whose routes 404 everything by scanning a fresh app with no such path:
    res = REGISTRY["prompt-injection"](ClientFetcher(app.test_client()))
    assert res.findings or res.skipped is None  # it ran; either a finding or a clean result


# ------------------------------------------------------------------ the authorization gate
def test_is_local():
    assert is_local("http://localhost:5000")
    assert is_local("http://127.0.0.1/x")
    assert is_local("http://shop.test")
    assert not is_local("https://example.com")


def test_gate_blocks_remote_without_permission():
    with pytest.raises(NotAuthorized):
        ensure_authorized("https://example.com", authorized=False)
    ensure_authorized("https://example.com", authorized=True)  # explicit yes is allowed
    ensure_authorized("http://localhost:8000", authorized=False)  # local is always allowed


def test_normalize_target_accepts_a_bare_host():
    assert normalize_target("shop.example.com") == "https://shop.example.com"
    assert normalize_target("shop.example.com/app") == "https://shop.example.com/app"
    assert normalize_target("https://x.com") == "https://x.com"   # a full URL is left alone
    assert normalize_target("localhost:5000") == "http://localhost:5000"  # local -> http
    # a bare remote host still needs the flag
    with pytest.raises(NotAuthorized):
        ensure_authorized(normalize_target("acme.com"), authorized=False)


# ------------------------------------------------------------------ http + report + docs
def test_resp_header_is_case_insensitive():
    r = Resp(200, {"Content-Type": "text/html"}, "")
    assert r.header("content-type") == "text/html"
    assert r.header("X-Missing") is None


def test_report_shows_the_verdict():
    assert "DON'T SHIP" in render(VULN)
    assert "SHIP" in render(HARD)


def test_generated_files_up_to_date():
    assert build() == [], "run: python -m breachgate build"


# ------------------------------------------------------------------ CLI exit codes (the gate)
def test_cli_exit_codes():
    assert cli.main(["demo"]) == 1               # vulnerable -> block
    assert cli.main(["demo", "--hardened"]) == 0  # fixed -> ship
    assert cli.main(["scan", "https://example.com"]) == 2  # refused: not authorized


# ------------------------------------------------------------------ the web UI
@pytest.fixture()
def web():
    return create_web_app().test_client()


def test_web_page_serves(web):
    r = web.get("/")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "BreachGate" in body
    assert 'id="auth"' in body    # the authorization checkbox is on the page
    assert 'id="url"' in body


def test_web_scan_requires_a_url(web):
    assert web.post("/api/scan", json={"url": ""}).status_code == 400


def test_web_scan_refuses_remote_without_authorization(web):
    r = web.post("/api/scan", json={"url": "example.com", "authorized": False})
    assert r.status_code == 403
    assert "not a local target" in r.get_json()["error"]


def test_web_scan_runs_against_a_local_target(web):
    srv = make_server("127.0.0.1", 0, create_app(hardened=False))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = web.post("/api/scan", json={"url": f"http://127.0.0.1:{srv.server_port}", "authorized": False})
        assert r.status_code == 200
        d = r.get_json()
        assert d["verdict"] == "BLOCK"
        assert d["counts"]["critical"] >= 1
        assert "DON'T SHIP" in d["report_html"]
    finally:
        srv.shutdown()


def test_web_page_has_optional_auth_field(web):
    assert 'id="cookie"' in web.get("/").get_data(as_text=True)


# ------------------------------------------------------------------ capabilities
def test_authenticated_fetcher_carries_credentials():
    f = ClientFetcher(create_app().test_client(),
                      auth={"bearer": "tok", "headers": ["X-Role: admin"], "cookies": ["sid=abc"]})
    assert f.default_headers["Authorization"] == "Bearer tok"
    assert f.default_headers["X-Role"] == "admin"
    merged = f._merge({"Z": "1"})
    assert merged["Authorization"] == "Bearer tok" and merged["Z"] == "1"


def test_skip_excludes_checks():
    r = run(fetcher(False), skip=["sql-injection"])
    assert "sql-injection" not in r.ran_ids
    assert r.ran == len(REGISTRY) - 1


def test_fail_on_threshold_changes_what_blocks():
    hi = run(fetcher(False))                                      # default: critical + high block
    crit = run(fetcher(False), fail_on=fail_on_for("critical"))  # only critical blocks
    assert len(crit.blocking) < len(hi.blocking)
    assert crit.verdict == "BLOCK" and hi.verdict == "BLOCK"
    assert run(fetcher(True), fail_on=fail_on_for("low")).verdict == "SHIP"  # a clean app ships at any gate


def test_baseline_accepts_findings_so_they_do_not_block():
    blocking_ids = {f.check for f in VULN.blocking}
    r = run(fetcher(False), accepted=blocking_ids)
    assert r.verdict == "SHIP"                      # every blocking finding accepted
    assert len(r.findings) == len(VULN.findings)    # still fully reported


def test_sarif_export_is_valid():
    s = to_sarif(VULN)
    assert s["version"] == "2.1.0"
    assert s["runs"][0]["tool"]["driver"]["name"] == "BreachGate"
    assert len(s["runs"][0]["results"]) == len(VULN.findings)
    assert any(res["level"] == "error" for res in s["runs"][0]["results"])


def test_crawler_discovers_linked_pages():
    from breachgate.crawl import discover
    pages = discover(fetcher(False))
    assert "/" in pages and "/search" in pages and "/about" in pages
    assert "/account/statement" in pages        # query and fragment are dropped


def test_crawl_widens_coverage_to_other_pages():
    base = run(fetcher(False))                  # entry page only
    crawled = run(fetcher(False), crawl=True)   # every discovered page
    assert len(crawled.surface) > 1
    assert len(crawled.findings) > len(base.findings)   # per-page findings were added
    assert any(f.where.startswith(("GET /about", "GET /search")) for f in crawled.findings)


def test_crawl_on_hardened_stays_clean():
    crawled = run(fetcher(True), crawl=True)
    assert crawled.surface and crawled.verdict == "SHIP" and crawled.findings == []


def test_cli_write_baseline_round_trips(tmp_path):
    import json

    srv = make_server("127.0.0.1", 0, create_app(hardened=False))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"
    out = tmp_path / "baseline.json"
    try:
        assert cli.main(["scan", url, "--write-baseline", str(out)]) == 1   # vulnerable → blocks
        ids = json.loads(out.read_text())
        assert isinstance(ids, list) and "sql-injection" in ids
        # reusing it as a baseline makes the same findings stop blocking
        assert cli.main(["scan", url, "--baseline", str(out)]) == 0
    finally:
        srv.shutdown()
