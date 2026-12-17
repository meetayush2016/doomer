# Research candidates

Metadata pulled from the GitHub API on 2026-12-18 (license / stars / last push). Re-check before depending on anything. Star counts are a rough signal only.

## A. Scanning engines (wrap as subprocesses)

| Repo | License | Stars | Last push | How we'd use it |
|---|---|---|---|---|
| projectdiscovery/nuclei | MIT | 33.8k | 2026-12-17 | Template-based checks. Passive mode: only `tech`, `misconfig`, `exposure` tags, no `intrusive`/`dos`. Deep mode adds more. |
| projectdiscovery/httpx | MIT | 10.7k | 2026-12-17 | Probing, status, title, tech detect, TLS info in one call. |
| projectdiscovery/wappalyzergo | MIT | 1.1k | 2026-12-17 | Tech fingerprinting rules (Go lib; httpx already bundles it). |
| projectdiscovery/subfinder | MIT | 15.0k | 2026-12-17 | Passive subdomain discovery. |
| projectdiscovery/naabu | MIT | 6.5k | 2026-12-17 | Port scan, **deep mode only**. |
| zaproxy/zaproxy | Apache-2.0 | 16.5k | 2026-12-17 | Baseline (passive) scan via Docker. Heavy, optional. |
| RetireJS/retire.js | Apache-2.0 | 4.2k | 2026-12-11 | Vulnerable JS library detection. Its signature repo can be reused directly. |
| nabla-c0d3/sslyze | **AGPL-3.0** | 3.8k | 2026-12-06 | TLS analysis. Run as a separate process only; don't link or embed it in a hosted service without reading AGPL terms. |
| drwetter/testssl.sh | **GPL-2.0** | n/a (API reported 1 star, likely a mirror or moved) | 2026-11-27 | Alternative TLS check, also as a subprocess. Confirm the canonical repo. |
| urbanadventurer/WhatWeb | GPL-2.0 | 7.1k | 2026-12-16 | Second-opinion fingerprinting. Reference only. |
| wpscanteam/wpscan | NOASSERTION (restrictive) | 9.9k | 2026-12-10 | WordPress-specific. License is non-commercial, so reference only. |
| humble (rfc-st/humble) | MIT | 386 | 2026-12-17 | HTTP security-header analyzer. Good rule list to borrow for our header checks. |
| mozilla/http-observatory | MPL-2.0 | 1.8k | 2024-10-22, **archived** | Don't depend on it. Borrow its scoring ideas for headers/cookies/CSP. |

Verdict: the core path is **httpx + nuclei (safe tags) + retire.js + sslyze + our own Python checks** for headers, cookies, DNS and email. Skip WPScan, Nikto and Observatory as dependencies.

## B. Data feeds (not repos)

| Source | Use |
|---|---|
| OSV.dev API (`api.osv.dev`) | Package/version to CVE matching. Free, no key. |
| NVD API | CPE to CVE for CMS and server software. Needs a free API key to avoid throttling. |
| FIRST EPSS API (`api.first.org/data/v1/epss`) | Exploit probability per CVE. Weights the score. |
| CISA KEV catalog (JSON; mirror at cisagov/kev-data) | "Known exploited" flag, which triggers the < 7 days cap. |
| crt.sh | Passive subdomain discovery via certificate transparency. |
| Shodan InternetDB (`internetdb.shodan.io`) | Passive open ports and CVEs per IP, free, no key. |

## C. Scoring and methodology references

- ossf/scorecard (Apache-2.0, 5.9k): check-based scoring design and weights.
- aquasecurity/trivy (Apache-2.0, 40.7k) and google/osv-scanner (Apache-2.0, 11.8k): how to turn vulnerability matches into a prioritized report.
- Mozilla Observatory's grading tables (archived repo) for headers and cookies.
- Public write-ups of SecurityScorecard/BitSight methodology for the "grade to breach likelihood" framing.

## D. Calibration targets (safe, intentionally vulnerable or well-configured)

- juice-shop/juice-shop (MIT) and digininja/DVWA (GPL-3.0): run locally in Docker as "bad" examples, which is the safest option.
- badssl.com: TLS failure cases. testphp.vulnweb.com: public Acunetix demo site.
- Well-configured examples: github.com, cloudflare.com, a static Cloudflare/GitHub Pages site.

## E. AI-pentest agents (ideas for the agent demo, don't ship their code)

| Repo | License | Notes |
|---|---|---|
| GreyDGL/PentestGPT | MIT | Agent loop and task-tree design. Last push 2026-07, so check it is still maintained. |
| xalgorix/xalgorix | Apache-2.0 | Autonomous agent that exploit-verifies. We will **not** exploit; study its planning loop only. |
| bcyw/ARTEX | AGPL-3.0 | Multi-agent design; AGPL, so reference only. |
| 0x4m4/hexstrike-ai | MIT | Offensive MCP toolkit. **Avoid**: out of scope for a passive scanner. |

## F. Claude skills and MCP servers

| Repo | License | Notes |
|---|---|---|
| mukul975/Anthropic-Cybersecurity-Skills | Apache-2.0 | 817 security skills mapped to ATT&CK etc. Useful to mine for check ideas and fix snippets. Unofficial third-party repo. |
| NVIDIA/SkillSpector | Apache-2.0 | Scanner for malicious or vulnerable agent skills. **Run it on any third-party skill before installing it.** |
| gadievron/raptor | NOASSERTION | Claude Code as offensive/defensive agent. Reference only. |
| bharat3645/voraxx-mcp-server | MIT | Tiny OSV and host-exposure MCP, 0 stars. Better to write our own thin OSV client than depend on it. |
| scadastrangelove/awesome-ai-security-tools | NOASSERTION | Curated list for further digging. |

Already available in this environment: `security-review` and `claude-api` skills, plus the browser tools.

## G. Recommended decisions from the research

1. **Wrap, don't fork.** MIT/Apache tools (httpx, nuclei, retire.js) are safe to bundle. AGPL/GPL tools (sslyze, testssl.sh) run only as external processes.
2. **Own the scoring code.** No existing project does "days until compromise"; Scorecard and Observatory only give us structure.
3. **Use API feeds for CVE/EPSS/KEV**, cached daily, rather than scraping.
4. **Don't install third-party skills unvetted.** Scan with SkillSpector first. Most cybersecurity skill repos here are young, unofficial collections.
5. **Calibrate locally** with Juice Shop and DVWA in Docker before touching any public test site.

## H. Not verified

- Whether testssl.sh's canonical repo has a different owner than the one queried.
- NVD, EPSS and Shodan InternetDB rate limits and terms (checked from memory, not fetched).
- Quality of any skill repo beyond its metadata. I did not read their contents.
