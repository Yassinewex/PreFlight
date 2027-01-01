<div align="center">

# 🚀 BreachGate

**Attack your own web app like a hacker — before you put it on the internet.**

BreachGate runs the break-ins a real attacker would try — **49 checks** across six families (injection,
broken access, auth, secrets/SSRF, misconfig, app logic) — against your app, then gives one answer: **SHIP ✅ or DON'T SHIP ❌.**

[![tests](https://github.com/Yassinewex/BreachGate/actions/workflows/tests.yml/badge.svg)](https://github.com/Yassinewex/BreachGate/actions/workflows/tests.yml)
![DAST](https://img.shields.io/badge/type-DAST-0078D4)
![OWASP](https://img.shields.io/badge/maps%20to-OWASP%20Top%2010-1F6FEB)
![vibe-code safe](https://img.shields.io/badge/for-vibe--coded%20apps-2ea36b)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)

<img src="docs/images/flow.svg" alt="BreachGate sends 49 attack checks across six families at your not-yet-live app, scores the result, and returns a verdict: ship it if clean, or a report of what to fix." width="920">

[Try it in 20 seconds](#-try-it-in-20-seconds) · [Web interface](#️-web-interface--scan-from-your-browser) · [What it attacks](#-what-it-attacks) · [Capabilities](#-capabilities) · [Standards](#-standards-it-meets) · [Scan a real site](#-scan-a-real-site-your-own-or-one-youre-authorized-to-test) · [With my other projects](#-with-my-other-projects)

</div>

---

## 📌 In one line
You built a site or an app — maybe fast, maybe with AI ("vibe coded"). Before it goes live, you want to know:
**can a hacker get in?** BreachGate plays the hacker. It fires real (but harmless) attacks at your running app,
and tells you plainly whether it's safe to ship — or exactly which doors are open.

It is the **dynamic** test of the running app. [DevSecOps-Pipeline](https://github.com/Yassinewex/DevSecOps-Pipeline)
checks the **code** before the build; BreachGate checks the **live app** before launch.

---

## 🚀 Try it in 20 seconds

No target to set up, no account. BreachGate ships with a deliberately vulnerable demo app and attacks it:

```
git clone https://github.com/Yassinewex/BreachGate
cd BreachGate
pip install -r requirements.txt
python -m breachgate demo
```

You get this (and it exits non-zero, so a pipeline stops here):

```
  critical command-injection      GET /tools/ping?host=
  critical exposed-secret         GET /
  critical path-traversal         GET /download?file=
  critical sql-injection          POST /login
  critical weak-jwt               GET /account?token=
  high     broken-access-control  GET /api/order/2
  ...
✗ DON'T SHIP — score 0/100 — 9 critical, 21 high, 16 medium, 3 low  (49 checks, 30 blocking)
```

Now scan the **fixed** version of the same app:

```
python -m breachgate demo --hardened       →   ✓ SHIP — score 100/100
```

| Command | What it does |
|---|---|
| `python -m breachgate demo` | Attack the bundled vulnerable app (offline) |
| `python -m breachgate serve` | Open the **web interface** in your browser |
| `python -m breachgate scan <url> --i-am-authorized` | Attack **your** running app |
| `python -m breachgate demo --report report.html` | Write the full HTML report |
| `python -m breachgate checks` | List every attack it runs |

Prefer a real command? `pip install .` once, then use **`breachgate`** anywhere in place of `python -m breachgate` (e.g. `breachgate demo`).

---

## 🖥️ Web interface — scan from your browser

Prefer a UI to the terminal? Start the built-in web app, type a target, tick the authorization box,
and read the verdict, every finding and its fix on the page — then download the full report.

```
python -m breachgate serve        →   BreachGate UI → http://127.0.0.1:8000
```

<div align="center">
<img src="docs/images/web-ui.png" alt="The BreachGate web interface: a URL field with an authorization checkbox, and a DON'T SHIP verdict with a score of 0/100, severity counts, and expandable findings each showing where, evidence and a fix." width="880">
</div>

The authorization checkbox is **required** for any non-local target — same ethical gate as the CLI.
The scanner runs on your own machine; the UI only talks to it.

---

## 🎯 What it attacks

**49 checks** across six attack families — the holes a quickly-built or AI-generated app ships with most often.
Each is light and non-destructive (a probe or two), so running the whole set against your own app is safe.
Every check maps to the OWASP Top 10. Full list with evidence in **[docs/CHECKS.md](docs/CHECKS.md)**.

| Family | Checks |
|---|---|
| 💉 **Injection** | SQL injection · error-based SQL injection · NoSQL injection · command injection (RCE) · server-side template injection (SSTI) · reflected XSS · stored XSS · CRLF / response splitting · path traversal · XML external entity (XXE) |
| 🚪 **Broken access** | IDOR (read & write / BOLA) · unauthenticated GraphQL mutation · exposed admin panel · mass assignment · price tampering |
| 🔑 **Authentication** | default credentials · weak password policy · unsigned (alg:none) JWT · weak JWT secret (forgeable) · no rate limit · user enumeration · session fixation · guessable password-reset token |
| 🗝️ **Secrets / exposure** | exposed API key · secret in URL query · SSRF to cloud metadata · verbose error leak · exposed `.env` / `.git` / `.aws` files |
| ⚙️ **Misconfiguration** | missing security headers · CORS reflects any origin · clickjacking · insecure cookie · directory listing · cacheable sensitive page · version disclosure · outdated library (CVEs) · dangerous HTTP methods (PUT/DELETE) · host-header injection · GraphQL introspection |
| 🧠 **Business & app logic** | prompt injection · open redirect · unrestricted file upload · missing CSRF protection · checkout-step bypass · negative-quantity refund · race condition / double-spend · insecure deserialization (pickle) · missing Subresource Integrity (SRI) |

Each is **critical / high / medium / low** by impact. Adding one is a single function with an `@check`
decorator — the verdict, the coverage list and the report pick it up automatically.

---

## 📸 The verdict

<img src="docs/images/report.png" alt="The HTML report: a DON'T SHIP banner, score 0, severity counts, and each finding with where it was proven, the OWASP class, the evidence, and a one-line fix" width="860">

---

## 🧮 How the verdict works
Every finding at **critical** or **high** blocks the ship. The score starts at 100 and each finding subtracts by
severity. So the bundled vulnerable app = **DON'T SHIP, 0/100**; once fixed = **SHIP, 100/100**. The same gate runs
in CI: `breachgate scan` exits non-zero on a block, so it can stop a deploy on its own.

---

## 🧰 Capabilities

BreachGate is a full pre-launch gate, not just a scanner. At a glance:

| Capability | What it gives you | How |
|---|---|---|
| **49 OWASP-mapped checks** | Six attack families, rated critical → low | `demo`, `scan` |
| **Web interface** | Scan and read the verdict in your browser | `serve` |
| **Authenticated scanning** | Test the part of the app behind a login | `--cookie` / `--bearer` / `--login-url` |
| **Crawler** | Find linked pages and test each, not just the entry page | `--crawl` |
| **Configurable gate** | Decide what severity blocks a release; accept known findings | `--fail-on` / `--skip` / `--baseline` |
| **CI / SARIF** | Findings in GitHub code scanning; non-zero exit stops a pipeline | `--format sarif` / `--report *.sarif` |
| **HTML / JSON / SARIF reports** | Share with people or feed another tool | `--report out.{html,json,sarif}` |
| **Ethical gate** | Refuses any target you haven't said you're authorized to test | `--i-am-authorized` |

Full how-to for each in [Use it for real](#-use-it-for-real).

---

## 📐 Standards it meets

- **OWASP Top 10 (2021)** — every one of the 49 checks maps to a Top-10 category, printed on each finding and in [docs/CHECKS.md](docs/CHECKS.md).
- **SARIF 2.1.0** — the industry finding format: upload straight to **GitHub code scanning**, or read it in any SARIF-aware tool.
- **CI gate** — a standard non-zero exit on a block, so it stops a pipeline like any linter or test suite would.
- **Responsible scoping** — an authorized-targets-only gate, the norm for legal, ethical security testing.

It's the **dynamic (DAST)** half of a secure-SDLC; the static/code and cloud-config halves (SAST, SCA, CSPM, and the NIS2 / ISO 27001 mapping) live in [DevSecOps-Pipeline](https://github.com/Yassinewex/DevSecOps-Pipeline) and [Cloud-Guard](https://github.com/Yassinewex/Cloud-Guard).

---

## 🌐 Scan a real site (your own, or one you're authorized to test)

Point it at a live site — your own, or a client's where you have **written permission** (a pentest
engagement). Pass a full URL or just the host; a bare host is completed for you:

```
python -m breachgate scan shop.example.com --i-am-authorized
python -m breachgate scan https://shop.example.com --report report.html --i-am-authorized
```

A **staging copy is safer than production**: the checks send real requests — they upload a test file,
try a tiny transfer, submit a reset — so run it at a quiet time and review the site afterwards.

## 🛡️ Only scan what you own or may test

Scanning a system you don't own or have written permission to test is **illegal** in most countries. BreachGate
enforces this: any non-local target is **refused** unless you pass `--i-am-authorized`, your explicit statement
that you own it or hold permission to test it.

```
python -m breachgate scan https://example.com
→ Refusing to scan https://example.com: it is not a local target.
  Scan only systems you own or have written permission to test.
```

Localhost is always allowed; everything else needs that flag. That gate is what keeps BreachGate a
**defensive** tool — for your own apps before launch, or authorized security testing.

---

## 🔧 Use it for real

**Scan behind a login.** Most of an app lives after sign-in, so point the scanner at an authenticated
session — a cookie, a bearer token, or a login form it submits first:

```
# carry a session cookie (or a bearer token) on every request
python -m breachgate scan https://app.example.com --cookie "session=eyJ..." --i-am-authorized
python -m breachgate scan https://app.example.com --bearer "<jwt>" --i-am-authorized

# or log in first, then scan as that user
python -m breachgate scan https://app.example.com --login-url /login \
  --login-data "username=qa&password=..." --i-am-authorized
```

**Tune the gate.** Choose the severity that blocks a release, skip a check, or accept known findings
from a baseline file so they stop failing the build:

```
python -m breachgate scan <url> --fail-on critical --i-am-authorized   # only criticals block
python -m breachgate scan <url> --skip no-rate-limit,version-disclosure --i-am-authorized
python -m breachgate scan <url> --baseline accepted.json --i-am-authorized
```

`accepted.json` is just a list of check ids you've reviewed and accepted: `["version-disclosure", "clickjacking"]`.
Let BreachGate write the first one for you with `--write-baseline accepted.json`, then edit it down to the findings you truly accept.

**Crawl the whole app.** By default it tests the entry page; add `--crawl` to follow same-origin links
and run the page-level checks (security headers, exposed secrets, missing SRI, outdated libraries,
insecure cookies, clickjacking) on **every page it finds** — so a leak on `/admin` or `/checkout` is caught too:

```
python -m breachgate scan <url> --crawl --max-pages 50 --i-am-authorized
```

**Plug into CI (SARIF → GitHub code scanning).** BreachGate exits non-zero on a block and can emit SARIF,
so findings show up in the repo's Security tab:

```yaml
# .github/workflows/breachgate.yml
- run: pip install -r requirements.txt
- run: python -m breachgate scan "$STAGING_URL" --i-am-authorized --fail-on high --report bg.sarif
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: bg.sarif
```

`--format json|sarif|table` also prints to stdout; `--report out.html|out.json|out.sarif` writes by extension.
A ready-to-copy workflow is in **[.github/workflows/breachgate.yml](.github/workflows/breachgate.yml)** — run it on demand with a target URL.

---

## 📊 Honest about what it is
- The engine, the 49 checks, the capabilities, the verdict and the report are the original work here, and it's fully tested (75 tests).
- **No false confidence.** The report ends with a coverage list — every check, ✓ clean or ✗ flagged — and says plainly that a clean result means *these* checks passed on the paths it reached, not that the app is secure. Untested routes and business logic can still hold flaws.
- It's a focused DAST: 49 high-value checks mapped to the OWASP Top 10 — a strong pre-launch gate, not a replacement for OWASP ZAP or Burp on a mature app.
- The numbers above come from the **bundled demo app**, which is deterministic. On a real target the findings are whatever your app actually does.
- It tests the running app from the outside. It does not read your source — that's [DevSecOps-Pipeline](https://github.com/Yassinewex/DevSecOps-Pipeline)'s job.

---

## 🧩 With my other projects

Prevent, detect, respond — and the attack that tests it all.

| Project | Side | Its part |
|---|---|---|
| 🚀 **BreachGate** | 🔵 prevent | Attacks your **running app** before launch — ship / don't-ship |
| 🔐 [**DevSecOps-Pipeline**](https://github.com/Yassinewex/DevSecOps-Pipeline) | 🔵 prevent | Blocks vulnerable **code** before the build (SAST, deps, containers) |
| 🔒 [**Cloud-Guard**](https://github.com/Yassinewex/Cloud-Guard) | 🔵 prevent | Fixes the **cloud config** before an attack (CSPM) |
| ☁️ [**Cloud-SOC**](https://github.com/Yassinewex/Cloud-SOC) | 🔵 detect | Catches the attack in the logs if a door was left open |
| 🔎 [**Detection-Lab**](https://github.com/Yassinewex/Detection-Lab) | 🔵 detect | The Windows detection rules |
| 🛡️ [**SOC**](https://github.com/Yassinewex/SOC) | 🔵 respond | Where the alerts land, for triage |
| 🎯 [**Red-Team-Lab**](https://github.com/Yassinewex/Red-Team-Lab) | 🔴 attack | Attacks the lab to test the defense |
| 🎣 [**Phishing-Analyzer**](https://github.com/Yassinewex/Phishing-Analyzer) | 🔵 detect | Reads the phishing email that starts it all |
| 🏢 [**Active Directory lab**](https://github.com/Yassinewex/Active-Directory-IIS-Lab) | 🎯 target | The network to attack and defend |

**The loop:** BreachGate and DevSecOps-Pipeline close the doors before launch → if one stays open, Cloud-SOC detects
the attack → the alert goes to the SOC → Red-Team-Lab proves whether the defense holds.

---

## ✅ Tests

| Test | What it checks |
|---|---|
| Each of 49 attacks | Fires on the vulnerable demo, stays silent on the hardened one (no false positives) |
| Verdict | Vulnerable = DON'T SHIP / 0 (9 crit, 21 high, 16 med, 3 low); hardened = SHIP / 100 |
| Coverage | Every check reported; nothing clean on vulnerable, all 49 clean on hardened |
| Gate | Local targets allowed; remote refused without `--i-am-authorized` |
| Docs | `CHECKS.md` and the sample result match the engine |
| Lint | `ruff` clean |

## 🗂️ Files

```
targetapp/   a deliberately vulnerable demo app — the practice target (DO NOT DEPLOY)
breachgate/   the attacks · the fetch layer · the ship/block verdict · the report · the auth gate
tests/       the tests (every attack, both ways)
samples/     the demo scan result (generated)
docs/        the attack catalog and the diagram
```

## 🎓 Skills shown
Web app security · DAST · OWASP Top 10 · SARIF & GitHub code scanning · CI/CD security gating ·
authenticated scanning · web crawling / surface discovery · SQL & command injection (RCE) · XSS (reflected & stored) ·
CRLF / response splitting · path traversal · SSRF · access control / IDOR (read & write) · JWT / auth flaws ·
session fixation · password-reset & password-policy security · CSRF · mass assignment · XXE ·
insecure deserialization · GraphQL security · Subresource Integrity · exposed secrets & VCS files ·
HTTP method hardening · business-logic abuse · vulnerable-component detection · prompt-injection testing ·
security gates · ethical scoping · Python · continuous testing
