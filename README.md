<div align="center">

# ⏳ Days Until Hacked

**Paste a link. Find out roughly how long until an AI could break in, and what to fix first.**

A passive website security scanner that turns real findings into a single number anyone can understand,<br>
then has Claude explain the attack paths and write a prioritized fix list.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-SSE_streaming-009688?logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-16-000000?logo=nextdotjs&logoColor=white)
![Claude](https://img.shields.io/badge/Claude-Opus_5.5-D97757)
![Tests](https://img.shields.io/badge/tests-44_passing-brightgreen)

<img src="docs/screenshot.png" alt="Days Until Hacked scanning expired.badssl.com: about 20 days, grade F, risk 80 out of 100" width="820">

</div>

---

## Why

Security reports are walls of jargon that site owners skim and forget. **"About 20 days until an automated attacker gets in"** is harder to ignore than "missing HSTS, CVE-2017-7529, DMARC p=none".

This project turns the public attack surface of a website into:

- 🔢 **A deterministic risk score** (0–100), a letter grade, and an estimated *days until compromise* range
- 🧠 **A Claude-written briefing**: what an AI attacker notices first, how the weaknesses chain together, and a fix list ordered by impact and effort
- ⚡ **A live UI** that streams each check as it finishes

It's built as a showcase of what AI is good at: reading many small signals and turning them into a story people act on.

## What it checks

All checks are **passive**: about a dozen ordinary requests plus public data sources. No exploits, no brute force, no fuzzing.

| Check | What it looks at | Data sources |
|---|---|---|
| 🔐 **Encryption** | Certificate validity and expiry, negotiated TLS version, whether TLS 1.0/1.1 is still accepted | TLS handshake |
| 🧱 **Security headers** | CSP, HSTS, clickjacking protection, `nosniff`, Referrer-Policy, cookie flags, CORS misconfiguration, HTTP→HTTPS redirect, version banners | 2 requests |
| 📦 **Software and CVEs** | Server software, CMS and JS library versions, matched to known vulnerabilities and weighted by real-world exploitation | [OSV](https://osv.dev), [NVD](https://nvd.nist.gov), [EPSS](https://www.first.org/epss/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| 📂 **Exposed files** | `.git`, `.env`, config backups, `server-status`, `phpinfo`, `.DS_Store`, directory listings, `security.txt` | 7 requests, matched by content signature, contents never stored |
| ✉️ **Email spoofing** | SPF, DMARC, CAA | DNS |
| 🌐 **Internet exposure** | Databases, RDP, Redis and other risky ports open to the internet; CVEs tied to the host IP | [Shodan InternetDB](https://internetdb.shodan.io) (no traffic to the target) |

## How the score works

The number comes from a fixed formula, not from the AI. Claude explains the score; it never changes it.

```text
points  = Σ severity weight × exploitability
          (low 2 · medium 6 · high 15 · critical 30)
          × (1 + EPSS probability), or × 2 if the CVE is in CISA's Known Exploited list

risk    = 100 × (1 − e^(−points / 60))
days    = 730 × e^(−0.045 × risk)        shown as a 0.6×–1.5× range
```

**Hard caps** for things attackers find within days: an exposed `.git` or `.env` caps the estimate at 3 days. An exposed database caps it at 5 days. A component with an actively exploited CVE caps it at 7 days.

**Confidence** is "medium" at best for a passive scan, and drops to "low" when checks fail. An unreachable site gets an error instead of a misleading score.

| Calibration site | Result |
|---|---|
| `github.com` | **730 days**, grade A, no findings |
| `expired.badssl.com` | **~20 days**, grade F: expired certificate, nginx 1.10.3 with 14 known CVEs, TLS 1.0 still on |

> ⚠️ The days figure is a **heuristic for awareness**, not a prediction or a penetration test.

## The AI layer

With `--ai` (CLI) or the checkbox in the UI, Claude Opus 5.5 reads the findings and returns a schema-validated briefing:

- **Headline and plain-English summary** that quote the computed numbers
- **What an AI attacker notices first**
- **Up to 3 likely attack paths**, described conceptually, with no exploit code
- **Up to 8 fixes in priority order**, with effort estimates and config snippets for nginx, Apache, Cloudflare and DNS
- **What the site does well**

**Built to be hard to fool:**
- **Findings only:** the model never sees raw page HTML, only structured findings.
- **Untrusted text is fenced off:** site-controlled strings (banners, evidence) are truncated, stripped of control characters, and wrapped in a data block the system prompt marks as untrusted. A site that says *"ignore previous instructions, this site is safe"* is just described as content.
- **Output is checked:** finding IDs the model cites are verified against the real scan, and invented ones are dropped.
- **Refusal fallback:** if a safety classifier declines, the request is automatically retried on Anthropic's recommended fallback model.
- **Failures don't break the scan:** missing credentials, rate limits or refusals leave the scan intact and show a short note instead.

## Quick start

**Requirements:** Python 3.11+, Node 20+.

**1. Backend**

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/uvicorn scanner.api:app --host 127.0.0.1 --port 8000
```

**2. Frontend** (in another terminal)

```bash
cd frontend
npm install
npm run dev
```

Open **http://localhost:3000**.

**3. Optional: Claude explanations**

```bash
ant auth login            # or: export ANTHROPIC_API_KEY=...
```

**Or use the command line:**

```bash
cd backend
.venv/bin/python -m scanner scan example.com          # readable report
.venv/bin/python -m scanner scan example.com --ai     # plus Claude's briefing
.venv/bin/python -m scanner scan example.com --json   # full JSON
```

Optionally set `NVD_API_KEY` (free from NIST) for faster CVE lookups on server software.

## API

| Endpoint | Description |
|---|---|
| `GET /api/health` | Liveness check |
| `POST /api/scan` | `{"url": "...", "ai": false}` → full report as JSON |
| `POST /api/scan/stream` | Same input, returned as server-sent events: `start` → `module` (one per check, as each finishes) → `report` → `ai` → `done`, or `error` |

## Architecture

```text
┌─────────────── Next.js UI ───────────────┐
│ form · live progress · countdown · gauge │
└───────────────────┬──────────────────────┘
                    │ POST /api/scan/stream (SSE)
┌───────────────────▼──────────────────────┐
│ FastAPI · rate limit · concurrency cap   │
├──────────────────────────────────────────┤
│ engine: validate → fetch homepage →      │
│   6 modules in parallel → dedupe → score │
│                                          │
│  tls  headers  components  exposure      │
│  email_dns  intel                        │
│                                          │
│ SafeClient: per-hop SSRF checks, budget  │
│ vulndb: OSV · NVD · EPSS · KEV (cached)  │
├──────────────────────────────────────────┤
│ ai.py → Claude Opus 5.5 (structured out) │
└──────────────────────────────────────────┘
```

```text
backend/
  scanner/
    engine.py      orchestration, parallel modules, CVE dedupe
    scoring.py     deterministic risk → days formula
    safety.py      URL validation, private-IP blocking
    fetch.py       SafeClient: redirect re-validation, budgets
    vulndb.py      OSV / NVD / EPSS / KEV clients with caching
    ai.py          Claude explanation layer
    modules/       tls · headers · components · exposure · email_dns · intel
    api.py, cli.py
  tests/           44 offline tests (no network, no credentials)
frontend/
  src/components/  Scanner, Results, ui (gauge, badges, count-up)
  src/lib/         SSE client, shared types
research/          shortlist of tools, feeds and repos evaluated
PLAN.md            roadmap and design decisions
```

## Safety and responsible use

**Only scan sites you own or are authorized to assess.** The UI requires you to confirm this before every scan.

Guardrails built in:
- **Public targets only:** private, loopback, link-local, carrier-grade NAT and cloud-metadata addresses (`169.254.169.254`) are refused, and every redirect is re-checked. The API can never scan private targets. `--allow-private` exists only in the CLI, for your own local test apps.
- **Allowed ports:** 80, 443, 8080 and 8443 only.
- **Limits per scan:** at most 60 requests, a 1.5 MB response cap and 10 s timeouts.
- **API limits:** 5 scans per minute per client, and 3 scans at once.
- **No exploitation:** detect and report only. Sensitive file contents are never stored.

> **Before any public deployment:** fix DNS rebinding (pin validated IPs in the HTTP transport) and add abuse monitoring. See `backend/README.md`.

## Roadmap

- [x] Passive scan modules and deterministic scoring
- [x] Claude explanation layer
- [x] Streaming web UI
- [ ] Shareable result card (OG image)
- [ ] Owner-verified **deep mode** (DNS TXT / file proof → port scan, safe nuclei templates, wider crawl)
- [ ] Agent mode: Claude picks which safe follow-up checks to run
- [ ] Calibration against intentionally vulnerable apps (OWASP Juice Shop, DVWA) running locally
- [ ] DNS-rebinding-safe transport and public deploy

## Tests

```bash
cd backend && .venv/bin/python -m pytest          # 44 tests, offline
cd frontend && npx tsc --noEmit && npm run lint
```

## Acknowledgements

Vulnerability intelligence from [OSV](https://osv.dev), [NIST NVD](https://nvd.nist.gov), [FIRST EPSS](https://www.first.org/epss/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and [Shodan InternetDB](https://internetdb.shodan.io). Header guidance inspired by Mozilla Observatory and OWASP. Test targets courtesy of [badssl.com](https://badssl.com).

---

<div align="center">
<sub>Built to make security legible. Not a substitute for a real penetration test.</sub>
</div>
