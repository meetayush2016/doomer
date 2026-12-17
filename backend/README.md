# Days Until Hacked: backend

Passive website scanner. It makes a small number of ordinary requests (about 12 per scan) plus public-data lookups, then scores the site and estimates "days until an AI could likely get in".

## Setup

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

## Use

```bash
.venv/bin/python -m scanner scan example.com           # readable report
.venv/bin/python -m scanner scan example.com --json    # full JSON report
.venv/bin/python -m scanner scan http://localhost:3000 --allow-private   # your own local test app only
.venv/bin/uvicorn scanner.api:app --host 127.0.0.1 --port 8000           # API: POST /api/scan {"url": "..."}
.venv/bin/python -m pytest                                               # offline unit tests
```

Optional: set `NVD_API_KEY` (free from NIST) for faster server-version CVE lookups.

## Modules

| Module | What it checks | Touches the target? |
|---|---|---|
| `tls` | Certificate validity/expiry, negotiated protocol, TLS 1.0/1.1 acceptance | TLS handshakes |
| `headers` | HSTS, CSP, framing, nosniff, Referrer-Policy, version banners, cookie flags, CORS reflection, HTTP→HTTPS redirect | 2 GETs |
| `components` | Fingerprints server software, CMS and JS libraries; matches versions to CVEs via OSV (npm) and NVD (server software), weighted by EPSS and CISA KEV; WordPress freshness | Up to 6 partial script fetches (first 4 KB) |
| `exposure` | `.git`, `.env`, config backups, server-status, phpinfo, `.DS_Store`, directory listing, security.txt. A finding needs a content signature, and file contents are never stored. | 7 GETs |
| `email_dns` | SPF, DMARC, CAA | DNS only |
| `intel` | Open risky ports and CVEs from Shodan InternetDB | None (third-party data) |

## Scoring (`scanner/scoring.py`)

- Points per finding: low 2, medium 6, high 15, critical 30. Multiplied by (1 + EPSS), or by 2 if the CVE is in CISA KEV.
- `risk = 100 × (1 − e^(−points/60))`
- `days = 730 × e^(−0.045 × risk)`, shown with a 0.6×–1.5× range.
- Exposed secrets or `.git` cap the estimate at 3 days. KEV components cap it at 7 days. Exposed databases cap it at 5 days.
- Confidence is "medium" at best for a passive scan, and "low" when core modules fail.
- If the homepage can't be loaded, the scan fails instead of producing a misleading score.

## AI explanation (`scanner/ai.py`)

`--ai` on the CLI, or `{"url": "...", "ai": true}` on the API, adds a Claude-written explanation: a headline, a plain-English summary, what an AI attacker would notice first, up to 3 likely attack paths, up to 8 fixes in priority order, and the site's good points.

- **Model:** `claude-opus-5-5`, medium effort, with structured outputs (Pydantic schema `AIExplanation`).
- **Refusals:** server-side fallback is on (`fallbacks: "default"`). If a safety classifier declines, the API retries on Anthropic's recommended fallback model, and the output notes it.
- **Score stays fixed:** the score is computed first and the model only explains it.
- **Prompt-injection defense:** the model sees findings, never page HTML. Site-controlled strings are truncated to 200 characters and stripped of control characters. They sit inside `<scan_data>`, which the system prompt marks as untrusted.
- **Output checks:** finding ids the model cites are checked against the real scan, and unknown ids are dropped.
- **Defensive only:** attack paths are conceptual, with no exploit code or payloads.
- **Failures don't break the scan:** missing credentials, rate limits, refusals or a truncated reply leave the scan intact and set `ai.error`.

Credentials: `ant auth login` (browser sign-in to a Claude Console account), or set `ANTHROPIC_API_KEY`.

## Safety

- Only http/https on ports 80, 443, 8080 and 8443. Every redirect hop is re-checked. Private, loopback, link-local, CGNAT and cloud-metadata addresses are refused.
- The API never allows private targets. `--allow-private` exists only in the CLI.
- 60-request budget per scan, 1.5 MB body cap, 10 s timeouts.
- API: 5 scans per minute per client, 3 concurrent scans, CORS limited to the local Next.js dev server.
- **Known gap before public deploy:** DNS rebinding. The host is resolved for validation, then resolved again by httpx. Pin the validated IP in a custom transport.

## Calibration so far (2026-12-18)

| Site | Result |
|---|---|
| github.com | 730 days, risk 0, grade A, no findings |
| expired.badssl.com | about 17–20 days, risk 80–83, grade F (expired cert, nginx 1.10.3 with 14 CVEs, TLS 1.0) |
| testphp/testasp.vulnweb.com | Unreachable from this network (connect timeout), so the scan correctly refuses to score |
