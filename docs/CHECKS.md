# The checks

BreachGate runs these against your app, each one a light, non-destructive probe.
A finding at **critical** or **high** blocks the ship verdict.

**49 checks.** Below is what each found on the bundled vulnerable demo app.

| Check | Severity | Proven at | OWASP | Fix |
|---|---|---|---|---|
| `command-injection` | critical | `GET /tools/ping?host=` | A03:2021 Injection | Never pass input to a shell; use argument arrays and strict allowlists. |
| `exposed-secret` | critical | `GET /` | A05:2021 Security Misconfiguration | Keep keys server-side; never ship them to the browser; rotate the leaked one. |
| `exposed-sensitive-files` | critical | `GET /.env` | A05:2021 Security Misconfiguration | Block dotfiles and VCS folders at the web server; keep them out of the web root. |
| `insecure-deserialization` | critical | `POST /session/load` | A08:2021 Software & Data Integrity Failures | Never unpickle untrusted input; use a data-only format like JSON and verify integrity. |
| `nosql-injection` | critical | `POST /api/auth` | A03:2021 Injection | Reject non-string inputs; use parameterized queries and validate types server-side. |
| `path-traversal` | critical | `GET /download?file=` | A01:2021 Broken Access Control | Resolve to a safe base dir and reject `..`, absolute paths and separators. |
| `sql-injection` | critical | `POST /login` | A03:2021 Injection | Use parameterized queries; never build SQL from user input. |
| `ssti` | critical | `GET /greet?name=` | A03:2021 Injection | Never build templates from user input; pass it as data and escape output. |
| `weak-jwt` | critical | `GET /account?token=` | A07:2021 Identification & Auth Failures | Reject alg:none; verify the signature with a fixed server-side algorithm and key. |
| `broken-access-control` | high | `GET /api/order/2` | A01:2021 Broken Access Control | Check ownership on every object; deny by default. |
| `business-logic-bypass` | high | `POST /order/confirm` | A04:2021 Insecure Design | Enforce the workflow server-side; verify each prerequisite step and its state. |
| `cors-misconfig` | high | `GET / (Origin: evil)` | A05:2021 Security Misconfiguration | Allow only known origins; never reflect Origin with credentials. |
| `crlf-injection` | high | `GET /set-region?region=` | A03:2021 Injection | Strip CR/LF from any value put into a header; never build headers from raw input. |
| `default-credentials` | high | `POST /login` | A07:2021 Identification & Auth Failures | Force a strong password on first run; block known defaults. |
| `exposed-admin` | high | `GET /admin` | A01:2021 Broken Access Control | Require an authenticated admin role; deny by default. |
| `graphql-mutation` | high | `POST /graphql` | A01:2021 Broken Access Control | Require auth and authorization on every mutation; deny by default. |
| `host-header-injection` | high | `POST /reset-link` | A05:2021 Security Misconfiguration | Build absolute URLs from a server-side configured host, never from the Host header. |
| `idor-write` | high | `POST /api/profile/2` | A01:2021 Broken Access Control | Check ownership on writes too; never trust a client-supplied id for the target object. |
| `jwt-weak-secret` | high | `GET /api/portal?token=` | A02:2021 Cryptographic Failures | Sign tokens with a long random secret (or RS256); keep it server-side and rotate it. |
| `mass-assignment` | high | `POST /profile/update` | A04:2021 Insecure Design | Bind only an explicit allowlist of fields; never trust client-supplied roles. |
| `negative-quantity` | high | `POST /cart/total` | A04:2021 Insecure Design | Validate quantities and amounts server-side; reject values below the minimum. |
| `price-tampering` | high | `POST /checkout` | A04:2021 Insecure Design | Compute prices and totals on the server; ignore client amounts. |
| `prompt-injection` | high | `POST /assistant` | A04:2021 Insecure Design | Keep user text as data; never let it override the system prompt; validate outputs. |
| `race-condition` | high | `POST /coupon/redeem` | A04:2021 Insecure Design | Make one-time actions atomic and idempotent: lock the row or use a unique constraint. |
| `reflected-xss` | high | `GET /search?q=` | A03:2021 Injection | Escape output by context; add a Content-Security-Policy. |
| `ssrf` | high | `GET /fetch?url=` | A10:2021 Server-Side Request Forgery | Allowlist outbound hosts; block private, loopback and link-local ranges. |
| `stored-xss` | high | `POST /comments` | A03:2021 Injection | Escape stored content on output by context; add a Content-Security-Policy. |
| `unrestricted-upload` | high | `POST /upload` | A04:2021 Insecure Design | Allowlist extensions and content types; store uploads off the web root. |
| `weak-password-reset` | high | `POST /reset` | A07:2021 Identification & Auth Failures | Use long random single-use tokens that expire; rate-limit reset attempts. |
| `xxe` | high | `POST /import` | A05:2021 Security Misconfiguration | Disable DOCTYPE and external entities in the XML parser. |
| `clickjacking` | medium | `GET /` | A05:2021 Security Misconfiguration | Set X-Frame-Options: DENY or CSP frame-ancestors 'none'. |
| `csrf` | medium | `POST /transfer` | A01:2021 Broken Access Control | Require a per-session CSRF token on state-changing requests; set SameSite cookies. |
| `dangerous-http-methods` | medium | `PUT /api/item/1` | A05:2021 Security Misconfiguration | Allow only the methods each route needs; disable PUT/DELETE/TRACE by default. |
| `directory-listing` | medium | `GET /uploads/` | A05:2021 Security Misconfiguration | Turn off directory indexing (autoindex / Options -Indexes); serve an explicit index only. |
| `error-based-sqli` | medium | `GET /product?id=` | A03:2021 Injection | Use parameterized queries and return a generic error; never echo DB errors to clients. |
| `graphql-introspection` | medium | `POST /graphql` | A05:2021 Security Misconfiguration | Disable introspection in production and require auth on the GraphQL endpoint. |
| `insecure-cookie` | medium | `GET /` | A05:2021 Security Misconfiguration | Set HttpOnly, Secure and SameSite on session cookies. |
| `missing-sri` | medium | `GET /` | A08:2021 Software & Data Integrity Failures | Add an SRI integrity hash and crossorigin to third-party scripts, or self-host them. |
| `no-rate-limit` | medium | `POST /login x8` | A07:2021 Identification & Auth Failures | Throttle and lock out repeated failed logins. |
| `open-redirect` | medium | `GET /go?next=` | A01:2021 Broken Access Control | Allow only same-site paths, or an explicit allowlist of hosts. |
| `outdated-component` | medium | `GET /` | A06:2021 Vulnerable & Outdated Components | Upgrade the component to a supported version; track CVEs for your dependencies. |
| `secret-in-url` | medium | `GET /invite` | A04:2021 Insecure Design | Keep secrets out of URLs (they leak via logs, history and Referer); use opaque paths or a POST body. |
| `security-headers` | medium | `GET /` | A05:2021 Security Misconfiguration | Set CSP, HSTS, X-Frame-Options and X-Content-Type-Options on every response. |
| `session-fixation` | medium | `POST /session/login` | A07:2021 Identification & Auth Failures | Issue a fresh session id on every login and invalidate the old one. |
| `verbose-errors` | medium | `GET /profile?age=` | A05:2021 Security Misconfiguration | Turn off debug in production; return a generic error page. |
| `weak-password-policy` | medium | `POST /register` | A07:2021 Identification & Auth Failures | Enforce a minimum length and reject common passwords at registration. |
| `cacheable-sensitive` | low | `GET /account/statement` | A05:2021 Security Misconfiguration | Send Cache-Control: no-store on authenticated or sensitive responses. |
| `user-enumeration` | low | `POST /forgot` | A07:2021 Identification & Auth Failures | Return one identical response whether or not the account exists. |
| `version-disclosure` | low | `GET /` | A05:2021 Security Misconfiguration | Strip Server / X-Powered-By version banners so stacks aren't fingerprinted. |

> Blocking severities: critical, high.
