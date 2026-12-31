<div align="center">

# 🚀 PreFlight

**Attack your own web app like a hacker — before you put it on the internet.**

PreFlight runs the break-ins a real attacker would try (SQL injection, XSS, IDOR, leaked keys,
price tampering, prompt injection…) against your app, then gives one answer: **SHIP ✅ or DON'T SHIP ❌.**

[![tests](https://github.com/Yassinewex/PreFlight/actions/workflows/tests.yml/badge.svg)](https://github.com/Yassinewex/PreFlight/actions/workflows/tests.yml)
![DAST](https://img.shields.io/badge/type-DAST-0078D4)
![OWASP](https://img.shields.io/badge/maps%20to-OWASP%20Top%2010-1F6FEB)
![vibe-code safe](https://img.shields.io/badge/for-vibe--coded%20apps-2ea36b)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)

<img src="docs/images/flow.svg" alt="PreFlight sends twelve attack probes at your not-yet-live app, scores the result, and returns a verdict: ship it if clean, or a report of what to fix." width="920">

[Try it in 20 seconds](#-try-it-in-20-seconds) · [What it attacks](#-what-it-attacks) · [The verdict](#-the-verdict) · [Only scan your own](#️-only-scan-what-you-own) · [With my other projects](#-with-my-other-projects)

</div>

---

## 📌 In one line
You built a site or an app — maybe fast, maybe with AI ("vibe coded"). Before it goes live, you want to know:
**can a hacker get in?** PreFlight plays the hacker. It fires real (but harmless) attacks at your running app,
and tells you plainly whether it's safe to ship — or exactly which doors are open.

It is the **dynamic** test of the running app. [DevSecOps-Pipeline](https://github.com/Yassinewex/DevSecOps-Pipeline)
checks the **code** before the build; PreFlight checks the **live app** before launch.

---

## 🚀 Try it in 20 seconds

No target to set up, no account. PreFlight ships with a deliberately vulnerable demo app and attacks it:

```
git clone https://github.com/Yassinewex/PreFlight
cd PreFlight
pip install -r requirements.txt
python -m preflight demo
```

You get this (and it exits non-zero, so a pipeline stops here):

```
  critical exposed-secret         GET /
  critical sql-injection          POST /login
  high     broken-access-control  GET /api/order/2
  ...
✗ DON'T SHIP — score 0/100 — 2 critical, 6 high, 4 medium  (12 checks, 8 blocking)
```

Now scan the **fixed** version of the same app:

```
python -m preflight demo --hardened       →   ✓ SHIP — score 100/100
```

| Command | What it does |
|---|---|
| `python -m preflight demo` | Attack the bundled vulnerable app (offline) |
| `python -m preflight scan <url> --i-am-authorized` | Attack **your** running app |
| `python -m preflight demo --report report.html` | Write the full HTML report |
| `python -m preflight checks` | List every attack it runs |

---

## 🎯 What it attacks

Twelve probes — the holes a quickly-built or AI-generated app ships with most often. Each is light and
non-destructive (a probe or two), so running the whole set against your own app is safe. Full list in
**[docs/CHECKS.md](docs/CHECKS.md)**.

| Attack | Severity | What it proves |
|---|---|---|
| **SQL injection** | critical | login (or a query) can be bypassed with crafted input |
| **Exposed secret** | critical | an API key is shipped to the browser |
| **Broken access control (IDOR)** | high | one user can read another's data |
| **Reflected XSS** | high | your input comes back as runnable HTML |
| **Price tampering** | high | the server trusts a price sent by the client |
| **Prompt injection** | high | your AI endpoint obeys "ignore previous instructions…" |
| **CORS / default creds** | high | any origin is trusted / `admin:admin` works |
| **Open redirect · missing headers** | medium | redirects anywhere / no CSP, HSTS, X-Frame-Options |
| **Verbose errors · no rate-limit** | medium | stack traces leak / logins aren't throttled |

Adding an attack is one function with an `@check` decorator — the verdict and report pick it up automatically.

---

## 📸 The verdict

<img src="docs/images/report.png" alt="The HTML report: a DON'T SHIP banner, score 0, severity counts, and each finding with where it was proven, the OWASP class, the evidence, and a one-line fix" width="860">

---

## 🧮 How the verdict works
Every finding at **critical** or **high** blocks the ship. The score starts at 100 and each finding subtracts by
severity. So the bundled vulnerable app = **DON'T SHIP, 0/100**; once fixed = **SHIP, 100/100**. The same gate runs
in CI: `preflight scan` exits non-zero on a block, so it can stop a deploy on its own.

---

## 🛡️ Only scan what you own

Scanning a system you don't own or have written permission to test is **illegal** in most countries. PreFlight
enforces this: a non-local target is **refused** unless you pass `--i-am-authorized` to confirm it's yours.

```
python -m preflight scan https://example.com
→ Refusing to scan: it is not a local target. Scan only systems you own or have permission to test.
```

This is what makes PreFlight a **defensive** tool — you run it on your own app, before you ship it.

---

## 📊 Honest about what it is
- The engine, the checks, the verdict and the report are the original work here, and it's fully tested (22 tests).
- It's a **starter DAST** — twelve high-value checks, not a replacement for OWASP ZAP or Burp on a mature app. Each check maps to the OWASP Top 10 so you can see exactly what it covers.
- The numbers above come from the **bundled demo app**, which is deterministic. On a real target the findings are whatever your app actually does.
- It tests the running app from the outside. It does not read your source — that's [DevSecOps-Pipeline](https://github.com/Yassinewex/DevSecOps-Pipeline)'s job.

---

## 🧩 With my other projects

Prevent, detect, respond — and the attack that tests it all.

| Project | Side | Its part |
|---|---|---|
| 🚀 **PreFlight** | 🔵 prevent | Attacks your **running app** before launch — ship / don't-ship |
| 🔐 [**DevSecOps-Pipeline**](https://github.com/Yassinewex/DevSecOps-Pipeline) | 🔵 prevent | Blocks vulnerable **code** before the build (SAST, deps, containers) |
| 🔒 [**Cloud-Guard**](https://github.com/Yassinewex/Cloud-Guard) | 🔵 prevent | Fixes the **cloud config** before an attack (CSPM) |
| ☁️ [**Cloud-SOC**](https://github.com/Yassinewex/Cloud-SOC) | 🔵 detect | Catches the attack in the logs if a door was left open |
| 🔎 [**Detection-Lab**](https://github.com/Yassinewex/Detection-Lab) | 🔵 detect | The Windows detection rules |
| 🛡️ [**SOC**](https://github.com/Yassinewex/SOC) | 🔵 respond | Where the alerts land, for triage |
| 🎯 [**Red-Team-Lab**](https://github.com/Yassinewex/Red-Team-Lab) | 🔴 attack | Attacks the lab to test the defense |
| 🎣 [**Phishing-Analyzer**](https://github.com/Yassinewex/Phishing-Analyzer) | 🔵 detect | Reads the phishing email that starts it all |
| 🏢 [**Active Directory lab**](https://github.com/Yassinewex/Active-Directory-IIS-Lab) | 🎯 target | The network to attack and defend |

**The loop:** PreFlight and DevSecOps-Pipeline close the doors before launch → if one stays open, Cloud-SOC detects
the attack → the alert goes to the SOC → Red-Team-Lab proves whether the defense holds.

---

## ✅ Tests

| Test | What it checks |
|---|---|
| Each attack | Fires on the vulnerable demo, stays silent on the hardened one (no false positives) |
| Verdict | Vulnerable = DON'T SHIP / 0; hardened = SHIP / 100 |
| Gate | Local targets allowed; remote refused without `--i-am-authorized` |
| Docs | `CHECKS.md` and the sample result match the engine |
| Lint | `ruff` clean |

## 🗂️ Files

```
targetapp/   a deliberately vulnerable demo app — the practice target (DO NOT DEPLOY)
preflight/   the attacks · the fetch layer · the ship/block verdict · the report · the auth gate
tests/       the tests (every attack, both ways)
samples/     the demo scan result (generated)
docs/        the attack catalog and the diagram
```

## 🎓 Skills shown
Web app security · DAST · OWASP Top 10 · SQL injection · XSS · access control / IDOR · prompt-injection testing ·
security gates · ethical scoping · Python · continuous testing
