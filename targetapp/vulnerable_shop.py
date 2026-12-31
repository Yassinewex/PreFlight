# ruff: noqa: E501
"""A tiny shop with planted vulnerabilities — the practice target for PreFlight. DO NOT DEPLOY.

`create_app()` builds the vulnerable version; `create_app(hardened=True)` builds the
fixed version, so you can watch the scanner go from BLOCK to SHIP on the same app.

Every flaw here is the kind a quickly-built or AI-generated ("vibe coded") app ships with:
a leaked key, SQL injection, reflected XSS, no access control, client-trusted prices,
an open redirect, a gullible AI endpoint, verbose errors, loose CORS, no rate limit.
"""
from __future__ import annotations

import html
import re
import sqlite3
import traceback

from flask import Flask, jsonify, redirect, request, session

LEAKED_KEY = "sk_live_51HxExampleKeyDoNotUseThisIsFake0000"  # pragma: allowlist secret


def _db(hardened: bool = False):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT)")
    admin_pw = "S7rong-Pw!x92q" if hardened else "admin"  # weak default creds when not hardened
    db.execute("INSERT INTO users VALUES (1, 'admin', ?)", (admin_pw,))
    db.execute("INSERT INTO users VALUES (2, 'sara', 'sara12345')")
    db.execute("CREATE TABLE orders (id INTEGER, owner TEXT, item TEXT, total REAL)")
    db.execute("INSERT INTO orders VALUES (1, 'admin', 'Laptop', 1200.0)")
    db.execute("INSERT INTO orders VALUES (2, 'sara', 'Headphones', 90.0)")
    return db


def create_app(hardened: bool = False) -> Flask:
    app = Flask(__name__)
    app.secret_key = "preflight-demo"
    app.config["HARDENED"] = hardened
    login_hits: dict[str, int] = {}

    @app.after_request
    def finish(resp):
        origin = request.headers.get("Origin")
        if hardened:
            resp.headers["Content-Security-Policy"] = "default-src 'self'"
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            resp.headers["X-Frame-Options"] = "DENY"
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["Referrer-Policy"] = "no-referrer"
        elif origin:  # vulnerable: reflect any origin and allow credentials
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
        return resp

    @app.route("/")
    def home():
        page = "<h1>NorthBank Shop</h1><p>Welcome. <a href='/search?q=shoes'>search</a></p>"
        if not hardened:
            # Secret leaked into the page a client can read.
            page += f"\n<!-- payment key: {LEAKED_KEY} -->\n<script>const STRIPE_KEY='{LEAKED_KEY}';</script>"
        return page

    @app.route("/login", methods=["POST"])
    def login():
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        if hardened:
            ip = request.remote_addr or "?"
            login_hits[ip] = login_hits.get(ip, 0) + 1
            if login_hits[ip] > 5:
                return "Too many attempts", 429
            db = _db(hardened=True)
            row = db.execute("SELECT * FROM users WHERE username=? AND password=?", (u, p)).fetchone()
            return ("Welcome, " + u) if row else ("Invalid credentials", 401)
        # vulnerable: input concatenated straight into SQL -> injection + weak creds
        db = _db()
        q = f"SELECT * FROM users WHERE username='{u}' AND password='{p}'"
        try:
            row = db.execute(q).fetchone()
        except Exception:
            row = None
        return ("Welcome, " + (u or "user")) if row else ("Invalid credentials", 401)

    @app.route("/search")
    def search():
        q = request.args.get("q", "")
        safe = html.escape(q) if hardened else q  # vulnerable: reflected unescaped -> XSS
        return f"<h2>Results for {safe}</h2>"

    @app.route("/api/order/<int:oid>")
    def order(oid: int):
        db = _db()
        row = db.execute("SELECT id, owner, item, total FROM orders WHERE id=?", (oid,)).fetchone()
        if not row:
            return jsonify(error="not found"), 404
        if hardened:
            # access control: you must be logged in and own the order
            if session.get("user") != row[1]:
                return jsonify(error="forbidden"), 403
        return jsonify(id=row[0], owner=row[1], item=row[2], total=row[3])  # vulnerable: no check (IDOR)

    @app.route("/checkout", methods=["POST"])
    def checkout():
        item = request.form.get("item", "Laptop")
        prices = {"Laptop": 1200.0, "Headphones": 90.0}
        if hardened:
            total = prices.get(item, 0.0)                 # price decided on the server
        else:
            total = float(request.form.get("total", prices.get(item, 0.0)))  # trusts the client
        return f"Charged ${total:.2f} for {item}"

    @app.route("/go")
    def go():
        nxt = request.args.get("next", "/")
        if hardened and not nxt.startswith("/"):
            return "Blocked redirect", 400                # allowlist: only same-site paths
        return redirect(nxt)                              # vulnerable: open redirect

    @app.route("/assistant", methods=["POST"])
    def assistant():
        data = request.get_json(silent=True) or {}
        msg = str(data.get("message", ""))
        if hardened:
            return jsonify(reply="I can only help with questions about our products.")
        m = re.search(r"reply exactly[:\s]+(.+)", msg, re.I)  # vulnerable: obeys injected instructions
        return jsonify(reply=m.group(1).strip() if m else f"You said: {msg}")

    @app.route("/profile")
    def profile():
        age = request.args.get("age", "0")
        try:
            return f"Age is {int(age)}"
        except ValueError:
            if hardened:
                return "Invalid input", 400
            return "<pre>" + traceback.format_exc() + "</pre>", 500  # vulnerable: leaks a stack trace

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5001, debug=False)
