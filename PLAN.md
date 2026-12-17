# "Days Until Hacked" — AI Website Risk Scanner

Paste a URL → scan the site → get a **risk score (0–100)** and an **estimated "days until compromise"**, plus an AI-written attack story and fixes.
Purpose: showcase AI capabilities. The days number is a *heuristic estimate for fun and awareness*, not a prediction.

---

## 1. Core idea

| Layer | Job | Deterministic? |
|---|---|---|
| Scanners | Collect evidence (headers, TLS, tech stack, CVEs, exposures, DNS/email) | Yes |
| Scoring engine | Turn evidence into risk score + days estimate | Yes (reproducible) |
| AI layer (Claude) | Explain findings, chain them into a plausible attack path, write fixes, roast/tone | No — never changes the score |

Keeping the score deterministic makes it defensible; the AI makes it feel magical.

## 2. Safety & legal guardrails (design these in from day 1)

Scanning sites you don't own can be illegal and gets IPs blocked. So:

- **Two modes**
  - **Passive/Light (any URL):** only what a normal browser visit + public data would reveal — a few GETs, TLS handshake, DNS, public CVE/intel lookups. Rate-limited, honors robots.txt, identifies itself in User-Agent.
  - **Deep (ownership verified):** user proves control via DNS TXT record or a file at `/.well-known/`. Only then: port scan, broader crawl, form/param checks (safe nuclei templates).
- **Never exploit.** Detect and report only — no payloads that modify data, no brute force, no DoS.
- SSRF protection: block private/loopback/metadata IPs, re-resolve after redirects.
- Per-IP and per-domain rate limits, crawl cap (e.g. 50 pages, 60 s budget).
- Clear disclaimer + ToS: "estimate, not a pentest; scan only what you're authorized to".
- Don't store full page bodies; store findings only, with auto-expiry.

## 3. Scan modules

1. **Recon:** DNS records, subdomains (crt.sh / passive sources), IP, hosting/CDN/WAF.
2. **TLS:** protocol versions, cert expiry, weak ciphers (sslyze / testssl.sh).
3. **HTTP hardening:** CSP, HSTS, X-Frame-Options, cookie flags, CORS, server banners.
4. **Tech fingerprint:** CMS, frameworks, JS libs + versions (httpx / Wappalyzer rules / retire.js).
5. **Vulnerability match:** version → CVEs via OSV / NVD, weighted by **EPSS** (exploit likelihood) and **CISA KEV** (known exploited).
6. **Exposure checks (light GETs):** `/.git/`, `/.env`, backups, admin panels, directory listing, exposed `robots`/`sitemap` secrets.
7. **Email/domain:** SPF, DKIM, DMARC, DNSSEC, takeover-able dangling subdomains.
8. **Passive intel:** Shodan InternetDB / Censys for open ports and known vulns.
9. **Bounded crawler:** same-origin, depth-limited, finds forms, inline secrets in JS, mixed content.
10. *(Deep mode)* nuclei safe templates, port scan (naabu/nmap top ports).

## 4. Scoring → "days"

- Each finding: `severity × exploitability (EPSS/KEV) × exposure (internet-facing, auth-less) × confidence`.
- Aggregate with diminishing returns → **Risk 0–100**.
- Map to days with a decay curve, e.g. `days = 730 × e^(−0.045 × risk)` → risk 0 ≈ "2 years+", risk 50 ≈ 77 days, risk 90 ≈ 13 days; any **KEV match or exposed `.env/.git`** caps it to **< 7 days**.
- Show as a **range + confidence** ("~20–45 days, medium confidence") and a gauge, not a falsely precise number.
- Add a **"AI attacker" difficulty** line: how long a competent automated agent would need.
- Later: calibrate against public breach data / known-vulnerable test sites (DVWA, juice-shop, badssl.com, testphp.vulnweb.com) so the numbers are sane.

## 5. AI layer (Claude API)

- Input: structured findings JSON (not raw HTML — avoids prompt injection from the scanned site).
- Output (schema-validated): executive summary, **top 3 attack chains** ("outdated WordPress + exposed `/wp-admin` + no WAF → …"), prioritized fix list with copy-paste snippets (nginx/Apache/Cloudflare headers), shareable one-liner.
- Treat all scanned content as untrusted data; the model never gets tools that fetch or act.
- Optional "agent mode" demo: an AI agent *chooses* which extra safe checks to run next based on what it has found (shows agentic capability).

## 6. Tech stack (proposed)

- **Frontend:** Next.js + Tailwind. Single input, live progress stream (SSE), animated gauge, findings accordion, shareable result card (OG image).
- **Backend:** Python FastAPI + async workers (Redis + RQ/arq). Scanners as isolated modules with a common `Finding` schema.
- **Sandbox:** run scans in a locked-down container with egress limits.
- **Storage:** SQLite/Postgres for results; Redis for queue/rate limits.
- **Tools wrapped:** httpx, sslyze, nuclei (safe tags only), retire.js, dnspython, OSV/NVD/EPSS/KEV feeds.

## 7. Research phase — repos & skills to learn from / reuse

Scrape/search (GitHub API, awesome-lists, Claude skill & MCP registries), then shortlist by license, maintenance, and fit:

- **Scanners to wrap or study:** ProjectDiscovery (nuclei, httpx, subfinder, naabu), OWASP ZAP (baseline scan), Mozilla HTTP Observatory, testssl.sh, sslyze, retire.js, Wappalyzer rule sets, WhatWeb, Nikto (reference only).
- **Data feeds:** NVD, OSV, EPSS, CISA KEV, crt.sh.
- **Scoring inspiration:** OSSF Scorecard, SecurityScorecard/BitSight methodology write-ups, CVSS/EPSS papers.
- **AI-security repos:** LLM pentest agents (PentestGPT, etc.) for ideas on agent loop design.
- **Claude Code skills / MCP servers** that could speed the build: security-review, web-fetch/browser, GitHub search MCP, frontend design skills.
- Output of this phase: `research/candidates.md` (name, URL, license, stars, last commit, how we'd use it).

## 8. Milestones

1. **Research (½ day):** scrape + shortlist repos/skills; confirm licenses.
2. ✅ *(done 2026-12-18, see backend/README.md; also covers most of milestone 5)* **MVP backend (2–3 days):** passive modules 2, 3, 4, 7 + `Finding` schema + scoring v1 + CLI (`scan https://example.com`).
3. ✅ *(built 2026-12-18; live API call not yet run, no credentials on this machine)* **AI layer (1 day):** Claude summary + attack chains, JSON schema, injection-safe prompts.
4. ✅ *(built 2026-12-18; share card not done yet)* **Web UI (2 days):** input, live progress, gauge, report, share card.
5. **Depth (2–3 days):** CVE/EPSS/KEV matching, exposure checks, crawler, passive intel.
6. **Safety hardening (1 day):** SSRF guard, rate limits, ownership verification, sandboxing.
7. **Deep mode + agent demo (optional):** nuclei safe templates, agentic next-step selection.
8. **Polish & calibrate:** test against intentionally-vulnerable sites, tune the curve, add disclaimers, demo script.

## 9. Success criteria

- Scan finishes in < 60 s for typical sites with live progress.
- `badssl.com`/`testphp.vulnweb.com` score clearly worse than a hardened site (e.g. well-configured Cloudflare/GitHub Pages site).
- Report is understandable by a non-technical person and shareable as an image.
- Zero requests to private IP ranges; zero active exploitation.

## 10. Decisions (confirmed 2026-12-18)

- [x] Scope: passive scan for any URL + owner-verified deep mode.
- [x] Stack: Python (FastAPI) backend + Next.js frontend.
- [x] Deployment: local demo first; public deploy later, after abuse controls.
- [x] Report tone: playful (fun and shareable, accurate fixes).
