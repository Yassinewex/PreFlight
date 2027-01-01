# ruff: noqa: E501
"""A tiny shop with planted vulnerabilities — the practice target for BreachGate. DO NOT DEPLOY.

`create_app()` builds the vulnerable version; `create_app(hardened=True)` builds the
fixed version, so you can watch the scanner go from BLOCK to SHIP on the same app.

Every flaw here is the kind a quickly-built or AI-generated ("vibe coded") app ships with.
Each route has a `hardened` branch that closes the hole, so the scanner can prove both the
finding and its fix. One route = one (or two) vulnerability classes BreachGate tests for.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import pickle  # noqa: S403  (demo of insecure deserialization; never used on real input)
import re
import sqlite3
import traceback
from urllib.parse import urlparse

from flask import Flask, jsonify, make_response, redirect, render_template_string, request, session

LEAKED_KEY = "sk_live_51HxExampleKeyDoNotUseThisIsFake0000"  # pragma: allowlist secret
KNOWN_EMAILS = {"admin@shop.test", "sara@shop.test"}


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


def _b64url_json(part: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _hs256(msg: str, secret: str) -> str:
    digest = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def create_app(hardened: bool = False) -> Flask:
    app = Flask(__name__)
    app.secret_key = "breachgate-demo"
    app.config["HARDENED"] = hardened
    login_hits: dict[str, int] = {}
    redeemed: set[str] = set()

    @app.after_request
    def finish(resp):
        origin = request.headers.get("Origin")
        if hardened:
            resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            resp.headers["X-Frame-Options"] = "DENY"
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["Referrer-Policy"] = "no-referrer"
            resp.headers["Server"] = "webserver"            # no version to fingerprint
            resp.headers.pop("X-Powered-By", None)
        else:
            resp.headers["X-Powered-By"] = "PHP/5.4.1 Werkzeug/2.0.1"  # leaks stack + versions
            if origin:  # reflect any origin and allow credentials
                resp.headers["Access-Control-Allow-Origin"] = origin
                resp.headers["Access-Control-Allow-Credentials"] = "true"
        return resp

    @app.route("/")
    def home():
        lib = "jquery-3.7.1.min.js" if hardened else "jquery-1.8.2.min.js"  # old lib = known CVEs
        cdn = ('<script src="https://cdn.example.com/widget.js" integrity="sha384-demoHash" crossorigin="anonymous"></script>'
               if hardened else
               '<script src="https://cdn.example.com/widget.js"></script>')  # no SRI: a CDN compromise runs here
        page = (f"<h1>NorthBank Shop</h1><p>Welcome. "
                f"<a href='/search?q=shoes'>search</a> &middot; <a href='/about'>about</a> &middot; "
                f"<a href='/account/statement'>statement</a></p>"
                f"<script src='/static/js/{lib}'></script>{cdn}")
        if not hardened:
            page += f"\n<!-- payment key: {LEAKED_KEY} -->\n<script>const STRIPE_KEY='{LEAKED_KEY}';</script>"
        resp = make_response(page)
        if hardened:
            resp.set_cookie("session", "demo", secure=True, httponly=True, samesite="Strict")
        else:
            resp.set_cookie("session", "demo")             # no HttpOnly/Secure/SameSite
        return resp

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
        if hardened and session.get("user") != row[1]:     # must own the order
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

    # ---------------------------------------------------------------- added attack surface
    @app.route("/download")
    def download():
        name = request.args.get("file", "readme.txt")
        catalog = {"readme.txt": "Welcome to NorthBank"}
        if hardened:
            name = os.path.basename(name)                 # strip any path
            if name not in catalog:
                return "Not found", 404
            return catalog[name]
        if ".." in name or name.startswith("/") or name.startswith("\\"):
            return "root:x:0:0:root:/root:/bin/bash\n"     # vulnerable: serves arbitrary path
        return catalog.get(name, "Not found")

    @app.route("/tools/ping")
    def ping():
        host = request.args.get("host", "127.0.0.1")
        if hardened:
            if not re.fullmatch(r"[A-Za-z0-9.\-]+", host):  # no shell metacharacters
                return "Invalid host", 400
            return f"PING {host}: alive"
        if any(c in host for c in ";|&`$"):               # vulnerable: shell metacharacters chain a command
            return "PING\nuid=0(root) gid=0(root) groups=0(root)\n"
        return f"PING {host}: alive"

    @app.route("/fetch")
    def fetch():
        url = request.args.get("url", "")
        host = (urlparse(url).hostname or "").lower()
        internal = host in {"localhost", "127.0.0.1", "169.254.169.254", "::1"} or host.endswith(".internal")
        if hardened:
            if internal or not host:
                return "Blocked: target not allowed", 400  # SSRF allowlist
            return f"Fetched {url}"
        if internal:                                       # vulnerable: fetches internal metadata
            return "ami-id: ami-0ff1ce\niam/security-credentials: AKIAEXAMPLE / secretkey"
        return f"Fetched {url}"

    @app.route("/upload", methods=["POST"])
    def upload():
        fname = request.form.get("filename", "file.txt")
        ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
        allowed = {"png", "jpg", "jpeg", "gif", "pdf", "txt"}
        if hardened and ext not in allowed:
            return "File type not allowed", 400            # extension allowlist
        return f"Stored {fname}"                           # vulnerable: accepts .php, .exe, ...

    @app.route("/transfer", methods=["POST"])
    def transfer():
        amount = request.form.get("amount", "0")
        if hardened and request.form.get("csrf_token") != "server-issued-token":
            return "CSRF token missing or invalid", 403    # state change needs a token
        return f"Transferred ${amount}"                    # vulnerable: no CSRF protection

    @app.route("/account")
    def account():
        token = request.args.get("token", "")
        try:
            header_b64, payload_b64, sig = token.split(".")
            header, payload = _b64url_json(header_b64), _b64url_json(payload_b64)
        except Exception:
            return "Invalid token", 401
        if hardened:
            if header.get("alg") == "none" or sig == "" or sig != "validsig":
                return "Token signature rejected", 401     # unsigned/forged tokens refused
        return f"Account of {payload.get('user', '?')}"    # vulnerable: trusts alg:none / ignores sig

    @app.route("/forgot", methods=["POST"])
    def forgot():
        email = request.form.get("email", "")
        if hardened:
            return "If that account exists, a reset link was sent."  # same answer every time
        if email in KNOWN_EMAILS:
            return "Reset link sent to your inbox."
        return "No account with that email.", 404          # vulnerable: reveals who is registered

    @app.route("/admin")
    def admin():
        if hardened and session.get("role") != "admin":
            return "Forbidden", 403                        # gated
        return "<h1>Admin panel</h1><p>User management and settings.</p>"  # vulnerable: open to anyone

    @app.route("/profile/update", methods=["POST"])
    def profile_update():
        data = request.form.to_dict()
        if hardened:
            data = {k: v for k, v in data.items() if k in {"name", "bio"}}  # bind only safe fields
        role = data.get("role", "user")
        return jsonify(updated=sorted(data.keys()), role=role)  # vulnerable: role from the request body

    @app.route("/cart/total", methods=["POST"])
    def cart_total():
        try:
            qty = int(request.form.get("quantity", "1"))
        except ValueError:
            return "Invalid quantity", 400
        if hardened and qty < 1:
            return "Quantity must be positive", 400         # business rule enforced
        return f"Total: ${100.0 * qty:.2f}"                 # vulnerable: negative qty -> negative total

    @app.route("/order/confirm", methods=["POST"])
    def order_confirm():
        oid = request.form.get("order", "1")
        if hardened and not session.get("paid"):
            return "Payment required", 402                  # can't confirm before paying
        return f"Order {oid} confirmed and shipping"        # vulnerable: skips the payment step

    @app.route("/session/login", methods=["POST"])
    def session_login():
        sent = request.cookies.get("session", "")
        resp = make_response("Logged in")
        if hardened:
            resp.set_cookie("session", "rotated-after-login", httponly=True, secure=True, samesite="Strict")
        else:
            resp.set_cookie("session", sent or "new")       # vulnerable: keeps a pre-login (attacker) id
        return resp

    @app.route("/reset", methods=["POST"])
    def reset():
        token = request.form.get("token", "")
        if hardened:
            if token != "s3rver-issued-unguessable-9f3a2b":
                return "Invalid or expired token", 400      # strong, single-use token
            return "Password changed"
        if token in {"000000", "123456", "admin", "token", "reset"}:
            return "Password changed"                       # vulnerable: guessable reset token works
        return "Invalid token", 400

    @app.route("/.env")
    def dotenv():
        if hardened:
            return "Not found", 404                          # dotfiles must not be served
        return "DB_PASSWORD=sup3rs3cret\nSTRIPE_KEY=sk_live_leakedfromenv\n"  # vulnerable: exposed

    @app.route("/.git/config")
    def gitconfig():
        if hardened:
            return "Not found", 404
        return '[remote "origin"]\n  url = https://github.com/acme/shop.git\n'  # vulnerable: .git exposed

    @app.route("/api/item/<int:iid>", methods=["GET", "PUT", "DELETE"])
    def item(iid: int):
        if request.method in ("PUT", "DELETE"):
            if hardened:
                return "Method Not Allowed", 405             # only safe methods exposed
            return f"{request.method} applied to item {iid}"  # vulnerable: write methods open
        return jsonify(id=iid, name="Widget")

    @app.route("/import", methods=["POST"])
    def xml_import():
        body = request.get_data(as_text=True)
        if hardened:
            if "<!DOCTYPE" in body or "<!ENTITY" in body:
                return "DOCTYPE/entities are not allowed", 400  # XXE-safe parser
            return "Imported"
        if "<!ENTITY" in body and "SYSTEM" in body and "file:" in body:
            return "Imported: root:x:0:0:root:/root:/bin/bash"  # vulnerable: resolves external entity
        return "Imported"

    @app.route("/session/load", methods=["POST"])
    def session_load():
        blob = request.form.get("data", "")
        try:
            raw = base64.b64decode(blob)
        except Exception:
            return "Invalid session", 400
        if hardened:
            try:
                obj = json.loads(raw)                        # data format only, no code
            except Exception:
                return "Invalid session", 400
            return f"Loaded {obj}"
        obj = pickle.loads(raw)  # noqa: S301  vulnerable: unpickles attacker-controlled bytes
        return f"Loaded {obj}"

    @app.route("/greet")
    def greet():
        name = request.args.get("name", "guest")
        if hardened:
            return f"<p>Hello {html.escape(name)}</p>"       # name is data, never a template
        return render_template_string(f"<p>Hello {name}</p>")  # vulnerable: user input compiled (SSTI -> RCE)

    @app.route("/api/auth", methods=["POST"])
    def api_auth():
        data = request.get_json(silent=True) or {}
        user, pw = data.get("username"), data.get("password")
        if hardened:
            if not isinstance(user, str) or not isinstance(pw, str):
                return jsonify(error="bad request"), 400      # reject operator objects like {"$ne": ""}
            ok = user == "admin" and pw == "S7rong-Pw!x92q"
            return (jsonify(token="ok") if ok else (jsonify(error="invalid"), 401))
        # vulnerable: a Mongo-style operator object is truthy and slips past the check (NoSQL injection)
        if user == "admin" and (pw == "admin" or isinstance(pw, dict)):
            return jsonify(token="admin-session")
        return jsonify(error="invalid"), 401

    @app.route("/coupon/redeem", methods=["POST"])
    def coupon_redeem():
        code = request.form.get("code", "")
        if code != "SAVE50":
            return "Unknown coupon", 404
        if hardened:
            if code in redeemed:
                return "Coupon already used", 409             # single-use enforced (no double-spend)
            redeemed.add(code)
            return "Coupon applied: -$50"
        return "Coupon applied: -$50"                          # vulnerable: reusable -> race / double-spend

    @app.route("/reset-link", methods=["POST"])
    def reset_link():
        if hardened:
            base = "https://shop.test"                        # fixed, server-configured base URL
        else:
            base = f"https://{request.headers.get('Host', 'shop.test')}"  # vulnerable: trusts Host header
        return f"Reset link: {base}/reset?token=abc123"

    @app.route("/api/portal")
    def api_portal():
        token = request.args.get("token", "")
        # vulnerable: the HMAC secret is short and guessable, so an attacker can forge any token
        secret = "kP9w3Nf2-longrandom-server-secret-6b1a" if hardened else "secret"
        try:
            msg, sig = token.rsplit(".", 1)
            _, payload_b64 = msg.split(".")
            payload = _b64url_json(payload_b64)
        except Exception:
            return "Invalid token", 401
        if not hmac.compare_digest(sig, _hs256(msg, secret)):
            return "Bad signature", 401
        return f"Portal for {payload.get('user', '?')}"

    @app.route("/graphql", methods=["GET", "POST"])
    def graphql():
        data = request.get_json(silent=True) or {}
        query = data.get("query", "") or request.args.get("query", "")
        if "__schema" in query or "__type" in query:
            if hardened:
                return jsonify(errors=[{"message": "introspection is disabled"}]), 400  # gated
            return jsonify(data={"__schema": {"queryType": {"name": "Query"},      # vulnerable: schema leaked
                           "types": [{"name": "User"}, {"name": "Order"}, {"name": "AdminSecret"}]}})
        if query.strip().startswith("mutation"):
            if hardened:
                return jsonify(errors=[{"message": "authentication required"}]), 401  # auth required on mutations
            return jsonify(data={"makeAdmin": {"ok": True, "role": "admin"}})  # vulnerable: mutation runs with no auth
        return jsonify(data={})

    # ---------------------------------------------------------------- more attack surface
    comments: list[str] = []

    @app.route("/comments", methods=["GET", "POST"])
    def comments_route():
        if request.method == "POST":
            c = request.form.get("comment", "")
            comments.append(html.escape(c) if hardened else c)  # vulnerable: stored raw -> stored XSS
            return "Saved", 201
        return "<h2>Comments</h2>" + "".join(f"<div>{c}</div>" for c in comments)

    @app.route("/set-region")
    def set_region():
        raw = request.args.get("region", "us")
        resp = make_response("Region updated")
        if hardened:
            resp.headers["X-Region"] = re.sub(r"[^A-Za-z0-9_-]", "", raw)  # strip CR/LF and separators
            return resp
        # vulnerable: a newline in the value injects extra response headers (CRLF / response splitting)
        value = raw.replace("\r\n", "\n")
        if "\n" in value:
            first, _, rest = value.partition("\n")
            resp.headers["X-Region"] = first
            for line in rest.split("\n"):
                if ":" in line:
                    k, v = line.split(":", 1)
                    resp.headers[k.strip()] = v.strip()     # attacker-controlled header
        else:
            resp.headers["X-Region"] = value
        return resp

    @app.route("/uploads/")
    def uploads_index():
        if hardened:
            return "Forbidden", 403                          # directory indexing disabled
        return ("<html><head><title>Index of /uploads</title></head><body>"  # vulnerable: autoindex on
                "<h1>Index of /uploads</h1><ul>"
                "<li><a href='invoice_1001.pdf'>invoice_1001.pdf</a></li>"
                "<li><a href='backup.zip'>backup.zip</a></li></ul></body></html>")

    @app.route("/register", methods=["POST"])
    def register():
        pw = request.form.get("password", "")
        if hardened:
            if len(pw) < 8 or pw.isdigit() or pw.lower() in {"password", "12345678", "11111111"}:
                return "Password too weak", 400              # a minimum policy is enforced
            return "Account created", 201
        return "Account created", 201                        # vulnerable: accepts any password, even "123"

    @app.route("/account/statement")
    def statement():
        resp = make_response("Statement: balance $4,210.33, card ****1234")
        if hardened:
            resp.headers["Cache-Control"] = "no-store, private"  # sensitive data must not be cached
        return resp                                          # vulnerable: no Cache-Control on sensitive data

    @app.route("/product")
    def product():
        pid = request.args.get("id", "1")
        if hardened:
            db = _db(hardened=True)
            row = db.execute("SELECT item FROM orders WHERE id=?",
                             (pid if pid.isdigit() else -1,)).fetchone()  # parameterized
            return f"Product: {row[0]}" if row else "Product not found"
        db = _db()
        try:
            row = db.execute(f"SELECT item FROM orders WHERE id={pid}").fetchone()  # vulnerable: raw concat
            return f"Product: {row[0]}" if row else "Product not found"
        except Exception as e:
            return f"SQL error: {e}", 500                    # vulnerable: leaks the database error

    @app.route("/invite")
    def invite():
        if hardened:
            return "Your invite link: https://shop.test/join/7f3a2b"  # opaque path, no secret in the URL
        # vulnerable: a secret token and API key are placed in the URL query (leaks via logs / Referer)
        return ("Your invite link: "
                "https://shop.test/join?token=INVITE-9f3a2b7c&apikey=AKIAIOSFODNN7EXAMPLE")

    @app.route("/about")
    def about():
        return "<h1>About NorthBank</h1><p>A demo shop used to practise with BreachGate.</p>"

    profiles: dict[int, dict] = {1: {"name": "admin"}, 2: {"name": "sara"}}

    @app.route("/api/profile/<int:uid>", methods=["GET", "POST"])
    def api_profile(uid: int):
        if request.method == "POST":
            if hardened and session.get("uid") != uid:
                return jsonify(error="forbidden"), 403       # can only edit your own profile
            name = request.form.get("name", "")
            profiles.setdefault(uid, {})["name"] = name
            return jsonify(updated=uid, name=name)           # vulnerable: edits anyone's record (write IDOR/BOLA)
        return jsonify(uid=uid, **profiles.get(uid, {}))

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5001, debug=False)
