# The checks

PreFlight runs these against your app, each one a light, non-destructive probe.
A finding at **critical** or **high** blocks the ship verdict.

**12 checks.** Below is what each found on the bundled vulnerable demo app.

| Check | Severity | Proven at | OWASP | Fix |
|---|---|---|---|---|
| `exposed-secret` | critical | `GET /` | A05:2021 Security Misconfiguration | Keep keys server-side; never ship them to the browser; rotate the leaked one. |
| `sql-injection` | critical | `POST /login` | A03:2021 Injection | Use parameterized queries; never build SQL from user input. |
| `broken-access-control` | high | `GET /api/order/2` | A01:2021 Broken Access Control | Check ownership on every object; deny by default. |
| `cors-misconfig` | high | `GET / (Origin: evil)` | A05:2021 Security Misconfiguration | Allow only known origins; never reflect Origin with credentials. |
| `default-credentials` | high | `POST /login` | A07:2021 Identification & Auth Failures | Force a strong password on first run; block known defaults. |
| `price-tampering` | high | `POST /checkout` | A04:2021 Insecure Design | Compute prices and totals on the server; ignore client amounts. |
| `prompt-injection` | high | `POST /assistant` | A04:2021 Insecure Design | Keep user text as data; never let it override the system prompt; validate outputs. |
| `reflected-xss` | high | `GET /search?q=` | A03:2021 Injection | Escape output by context; add a Content-Security-Policy. |
| `no-rate-limit` | medium | `POST /login x8` | A07:2021 Identification & Auth Failures | Throttle and lock out repeated failed logins. |
| `open-redirect` | medium | `GET /go?next=` | A01:2021 Broken Access Control | Allow only same-site paths, or an explicit allowlist of hosts. |
| `security-headers` | medium | `GET /` | A05:2021 Security Misconfiguration | Set CSP, HSTS, X-Frame-Options and X-Content-Type-Options on every response. |
| `verbose-errors` | medium | `GET /profile?age=` | A05:2021 Security Misconfiguration | Turn off debug in production; return a generic error page. |

> Blocking severities: critical, high.
