"""Tech fingerprinting and known-vulnerability matching for detected versions."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin

import httpx

from .. import vulndb
from ..context import ScanContext
from ..fetch import FetchError
from ..models import Finding, Severity
from ..safety import UnsafeTarget

NAME = "components"

# header, regex, product, NVD CPE prefix (None = fingerprint only)
SERVER_RULES = [
    ("server", r"Apache/(\d+\.\d+\.\d+)", "Apache HTTP Server", "cpe:2.3:a:apache:http_server"),
    ("server", r"nginx/(\d+\.\d+\.\d+)", "nginx", "cpe:2.3:a:f5:nginx"),
    ("server", r"Microsoft-IIS/(\d+\.\d+)", "Microsoft IIS", "cpe:2.3:a:microsoft:internet_information_services"),
    ("server", r"OpenSSL/(\d+\.\d+\.\d+[a-z]?)", "OpenSSL", "cpe:2.3:a:openssl:openssl"),
    ("server", r"PHP/(\d+\.\d+\.\d+)", "PHP", "cpe:2.3:a:php:php"),
    ("x-powered-by", r"PHP/(\d+\.\d+\.\d+)", "PHP", "cpe:2.3:a:php:php"),
]
NAMED_TECH = [
    ("server", r"cloudflare", "Cloudflare"),
    ("server", r"^nginx", "nginx"),
    ("server", r"^Apache", "Apache HTTP Server"),
    ("server", r"Microsoft-IIS", "Microsoft IIS"),
    ("server", r"GitHub\.com", "GitHub"),
    ("server", r"Vercel", "Vercel"),
    ("server", r"AmazonS3", "Amazon S3"),
    ("x-powered-by", r"Express", "Express"),
    ("x-powered-by", r"Next\.js", "Next.js"),
    ("x-powered-by", r"ASP\.NET", "ASP.NET"),
    ("x-powered-by", r"PHP", "PHP"),
    ("x-vercel-id", r".", "Vercel"),
    ("cf-ray", r".", "Cloudflare"),
    ("x-amz-cf-id", r".", "Amazon CloudFront"),
]
JS_LIBS = ["jquery", "bootstrap", "angular", "lodash", "moment", "vue", "react", "handlebars",
           "dompurify", "underscore", "jquery-ui", "jquery-migrate"]
JS_BANNERS = {
    "jquery": r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)",
    "bootstrap": r"Bootstrap v(\d+\.\d+\.\d+)",
    "angular": r"AngularJS v(\d+\.\d+\.\d+)",
    "lodash": r"(?:Lodash|lodash\.com)[^\n]{0,40}?(\d+\.\d+\.\d+)",
    "moment": r"//! moment\.js\s*\n//! version : (\d+\.\d+\.\d+)",
    "vue": r"Vue\.js v(\d+\.\d+\.\d+)",
    "handlebars": r"handlebars v(\d+\.\d+\.\d+)",
    "dompurify": r"DOMPurify (\d+\.\d+\.\d+)",
    "underscore": r"Underscore\.js (\d+\.\d+\.\d+)",
}
SCRIPT_SRC = re.compile(r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"']", re.I)
GENERATOR = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", re.I)


def _url_version(lib: str, url: str) -> str | None:
    name = re.escape(lib)
    patterns = [
        rf"(?<![a-z-]){name}(?:\.js)?[@/-]v?(\d+\.\d+\.\d+)",
        rf"(?<![a-z-]){name}(?:\.min)?\.js\?ver=(\d+\.\d+\.\d+)",
    ]
    for p in patterns:
        m = re.search(p, url, re.I)
        if m:
            return m.group(1)
    return None


def detect(headers: httpx.Headers, html: str, base_url: str) -> dict:
    """Pure fingerprinting over headers and HTML. Returns tech names, versioned servers, libs, scripts."""
    tech: list[str] = []
    servers: dict[str, tuple[str, str]] = {}  # product -> (version, cpe)
    for header, pattern, product, cpe in SERVER_RULES:
        m = re.search(pattern, headers.get(header, ""), re.I)
        if m and product not in servers:
            servers[product] = (m.group(1), cpe)
    for header, pattern, product in NAMED_TECH:
        if re.search(pattern, headers.get(header, ""), re.I) and product not in tech:
            tech.append(product)

    generator = None
    m = GENERATOR.search(html)
    if m:
        generator = m.group(1)
        tech.append(generator)
    if "/wp-content/" in html or "/wp-includes/" in html:
        tech.append("WordPress")

    scripts = [urljoin(base_url, s) for s in SCRIPT_SRC.findall(html)]
    libs: dict[str, str] = {}
    for src in scripts:
        for lib in JS_LIBS:
            if lib in libs:
                continue
            v = _url_version(lib, src)
            if v:
                libs[lib] = v
    return {"tech": list(dict.fromkeys(tech)), "servers": servers, "libs": libs,
            "scripts": scripts, "generator": generator}


def _sniff_banners(ctx: ScanContext, scripts: list[str], libs: dict[str, str], limit: int = 6) -> None:
    """Read the first few KB of likely library scripts to find version banners."""
    candidates = [s for s in scripts
                  if any(lib in s.lower() for lib in JS_BANNERS if lib not in libs)][:limit]
    for src in candidates:
        try:
            r = ctx.client.get(src, max_bytes=4096, headers={"Range": "bytes=0-4095"})
        except (httpx.HTTPError, FetchError, UnsafeTarget):
            continue
        head = r.text
        for lib, pattern in JS_BANNERS.items():
            if lib not in libs:
                m = re.search(pattern, head, re.I)
                if m:
                    libs[lib] = m.group(1)


def _vuln_finding(product: str, version: str, vulns: list[dict], epss: dict[str, float], kev: set[str],
                  source: str) -> Finding:
    cves = sorted({c for v in vulns for c in v["cves"]})
    in_kev = any(c in kev for c in cves)
    max_epss = max((epss.get(c, 0.0) for c in cves), default=None)
    sev = vulndb.max_severity([v["severity"] for v in vulns])
    if source == "server banner":
        # Distros backport fixes without changing the version string; trust it less.
        sev = vulndb.SEV_ORDER[max(1, vulndb.SEV_ORDER.index(sev) - 1)]
    if in_kev:
        sev = "critical"
    examples = "; ".join(f"{v['id']}: {v['summary'][:90]}" for v in vulns[:3] if v.get("summary"))
    return Finding(
        id=f"components.vuln.{product.lower().replace(' ', '_')}",
        module=NAME,
        title=f"{product} {version} has {len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'}"
              + (" (actively exploited)" if in_kev else ""),
        severity=Severity(sev),
        description=(f"Detected from {source}. "
                     + ("At least one is on CISA's Known Exploited Vulnerabilities list, so attackers "
                        "are already using it. " if in_kev else "")
                     + ("Version-based match; your distribution may have patched it without changing "
                        "the version string." if source == "server banner" else "")).strip(),
        evidence=examples or None,
        fix=f"Upgrade {product} to the latest supported version.",
        cves=cves[:50],
        epss=max_epss,
        kev=in_kev,
        cap_days=7 if in_kev else None,
    )


def run(ctx: ScanContext):
    if not ctx.homepage:
        raise RuntimeError(ctx.homepage_error or "Homepage could not be fetched")
    d = detect(ctx.homepage.headers, ctx.homepage.text, ctx.homepage.url)
    _sniff_banners(ctx, d["scripts"], d["libs"])
    facts = {"tech": d["tech"], "libraries": d["libs"],
             "servers": {k: v[0] for k, v in d["servers"].items()}, "scripts_seen": len(d["scripts"])}
    findings: list[Finding] = []

    jobs: list[tuple[str, str, str, object]] = []
    for lib, ver in d["libs"].items():
        jobs.append((lib, ver, "script URL or banner", lambda lib=lib, ver=ver: vulndb.osv_npm(ctx.intel, lib, ver)))
    for product, (ver, cpe) in d["servers"].items():
        jobs.append((product, ver, "server banner", lambda cpe=cpe, ver=ver: vulndb.nvd_cpe(ctx.intel, cpe, ver)))

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda j: j[3](), jobs))
        kev_future = pool.submit(vulndb.kev_set, ctx.intel)
        kev = kev_future.result()

    all_cves = [c for vulns in results for v in vulns for c in v["cves"]]
    epss = vulndb.epss_scores(ctx.intel, all_cves) if all_cves else {}

    for (product, ver, source, _), vulns in zip(jobs, results):
        if vulns:
            findings.append(_vuln_finding(product, ver, vulns, epss, kev, source))

    # WordPress freshness
    gen = d["generator"] or ""
    m = re.search(r"WordPress (\d+\.\d+(?:\.\d+)?)", gen)
    if m:
        latest = vulndb.latest_wordpress(ctx.intel)
        facts["wordpress"] = {"version": m.group(1), "latest": latest}
        if latest and _ver_tuple(m.group(1))[:2] < _ver_tuple(latest)[:2]:
            findings.append(Finding(
                id="components.wordpress_outdated", module=NAME,
                title=f"WordPress {m.group(1)} is behind the latest {latest}", severity=Severity.medium,
                description="Bots scan the whole internet for outdated WordPress within hours of each security release.",
                fix="Update WordPress core and enable automatic minor updates.",
            ))
    if re.search(r"Drupal [1-7]\b", gen):
        findings.append(Finding(
            id="components.drupal_eol", module=NAME, title="Drupal 7 or older (end of life)",
            severity=Severity.high, description="This version no longer gets security fixes.",
            fix="Migrate to a supported Drupal version.",
        ))
    return findings, facts


def _ver_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v))
