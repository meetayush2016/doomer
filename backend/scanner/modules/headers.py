"""HTTP hardening: security headers, cookie flags, CORS, HTTP->HTTPS redirect, version banners."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

import httpx

from ..context import ScanContext
from ..fetch import FetchError
from ..models import Finding, Severity
from ..safety import UnsafeTarget

NAME = "headers"
PROBE_ORIGIN = "https://dayshacked-cors-probe.example"
SESSIONISH = re.compile(r"sess|sid|token|auth|login|jwt", re.I)
VERSIONED = re.compile(r"\d+\.\d+")


def _f(id_: str, title: str, sev: Severity, desc: str, **kw) -> Finding:
    return Finding(id=f"headers.{id_}", module=NAME, title=title, severity=sev, description=desc, **kw)


def analyze_headers(headers: httpx.Headers, is_https: bool) -> tuple[list[Finding], dict]:
    """Pure function over response headers; unit-testable without network."""
    findings: list[Finding] = []
    facts: dict = {"present": sorted(k for k in headers.keys() if k.lower() in {
        "content-security-policy", "strict-transport-security", "x-frame-options",
        "x-content-type-options", "referrer-policy", "permissions-policy",
    })}

    hsts = headers.get("strict-transport-security")
    if is_https:
        if not hsts:
            findings.append(_f(
                "hsts_missing", "No HSTS header", Severity.medium,
                "Without HSTS, a first visit over HTTP can be intercepted and downgraded.",
                fix="Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
            ))
        else:
            m = re.search(r"max-age=(\d+)", hsts)
            if m and int(m.group(1)) < 15_552_000:
                findings.append(_f(
                    "hsts_short", "HSTS max-age is shorter than 6 months", Severity.low,
                    "A short max-age leaves gaps where downgrade attacks work again.",
                    evidence=hsts, fix="Use max-age=31536000 (one year).",
                ))

    csp = headers.get("content-security-policy")
    if not csp:
        findings.append(_f(
            "csp_missing", "No Content-Security-Policy", Severity.medium,
            "If any cross-site scripting bug exists, nothing stops injected scripts from running.",
            fix="Start with Content-Security-Policy-Report-Only, then enforce a policy such as "
                "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self'",
        ))
    else:
        script_src = _directive(csp, "script-src") or _directive(csp, "default-src") or ""
        if "'unsafe-inline'" in script_src and "'nonce-" not in script_src and "'sha" not in script_src \
                and "'strict-dynamic'" not in script_src:
            findings.append(_f(
                "csp_unsafe_inline", "CSP allows inline scripts", Severity.low,
                "'unsafe-inline' cancels most of CSP's protection against cross-site scripting.",
                evidence=f"script-src {script_src}",
                fix="Replace 'unsafe-inline' with nonces or hashes.",
            ))

    frame_ancestors = csp and _directive(csp, "frame-ancestors")
    if not headers.get("x-frame-options") and not frame_ancestors:
        findings.append(_f(
            "clickjacking", "Page can be framed by other sites", Severity.low,
            "Attackers can overlay this page inside their own and trick users into clicking.",
            fix="Add X-Frame-Options: DENY or CSP frame-ancestors 'self'.",
        ))

    if (headers.get("x-content-type-options") or "").lower() != "nosniff":
        findings.append(_f(
            "nosniff_missing", "No X-Content-Type-Options: nosniff", Severity.low,
            "Browsers may guess content types and run uploaded files as scripts.",
            fix="Add X-Content-Type-Options: nosniff",
        ))

    if not headers.get("referrer-policy"):
        findings.append(_f(
            "referrer_missing", "No Referrer-Policy", Severity.info,
            "Full URLs, possibly including tokens, may leak to third-party sites.",
            fix="Add Referrer-Policy: strict-origin-when-cross-origin",
        ))

    banners = {h: headers[h] for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator")
               if h in headers}
    facts["banners"] = banners
    leaky = {h: v for h, v in banners.items() if VERSIONED.search(v)}
    if leaky:
        findings.append(_f(
            "version_disclosure", "Server software versions are disclosed", Severity.low,
            "Exact versions let automated tools match the site against known vulnerabilities instantly.",
            evidence="; ".join(f"{h}: {v}" for h, v in leaky.items()),
            fix="Hide versions (nginx: server_tokens off; Apache: ServerTokens Prod; PHP: expose_php = Off).",
        ))

    findings.extend(_cookie_findings(headers.get_list("set-cookie"), is_https, facts))
    return findings, facts


def _directive(csp: str, name: str) -> str | None:
    for part in csp.split(";"):
        tokens = part.strip().split(None, 1)
        if tokens and tokens[0].lower() == name:
            return tokens[1] if len(tokens) > 1 else ""
    return None


def _cookie_findings(cookies: list[str], is_https: bool, facts: dict) -> list[Finding]:
    no_secure, no_httponly, no_samesite = [], [], []
    for c in cookies:
        name = c.split("=", 1)[0].strip()
        attrs = {a.strip().split("=", 1)[0].lower() for a in c.split(";")[1:]}
        if is_https and "secure" not in attrs:
            no_secure.append(name)
        if "httponly" not in attrs and SESSIONISH.search(name):
            no_httponly.append(name)
        if "samesite" not in attrs:
            no_samesite.append(name)
    facts["cookies"] = [c.split("=", 1)[0].strip() for c in cookies]
    out: list[Finding] = []
    if no_httponly:
        out.append(_f(
            "cookie_httponly", "Session-like cookies readable by JavaScript", Severity.medium,
            "Any cross-site scripting bug can steal these cookies and hijack accounts.",
            evidence=", ".join(no_httponly), fix="Set the HttpOnly flag on session cookies.",
        ))
    if no_secure:
        out.append(_f(
            "cookie_secure", "Cookies sent without the Secure flag", Severity.low,
            "These cookies can leak over plain HTTP.",
            evidence=", ".join(no_secure), fix="Set the Secure flag on all cookies.",
        ))
    if no_samesite:
        out.append(_f(
            "cookie_samesite", "Cookies without SameSite", Severity.info,
            "Browsers default to Lax, but an explicit value avoids cross-site request surprises.",
            evidence=", ".join(no_samesite), fix="Set SameSite=Lax (or Strict) explicitly.",
        ))
    return out


def run(ctx: ScanContext):
    if not ctx.homepage:
        raise RuntimeError(ctx.homepage_error or "Homepage could not be fetched")
    findings, facts = analyze_headers(ctx.homepage.headers, ctx.is_https)

    # HTTP -> HTTPS redirect
    if ctx.is_https and ctx.port in (None, 443):
        try:
            r = ctx.client.get(f"http://{ctx.host}/", max_bytes=2048, insecure=True)
            facts["http_redirects_to_https"] = urlsplit(r.url).scheme == "https"
            if not facts["http_redirects_to_https"]:
                findings.append(_f(
                    "no_https_redirect", "HTTP does not redirect to HTTPS", Severity.medium,
                    "Visitors who type the address without https:// stay on an unencrypted page.",
                    evidence=f"http://{ctx.host}/ answered {r.status} without redirecting",
                    fix="Redirect all HTTP requests to HTTPS with a 301.",
                ))
        except (httpx.HTTPError, FetchError, UnsafeTarget) as e:
            facts["http_redirects_to_https"] = None
            facts["http_probe_error"] = type(e).__name__

    # CORS: does the server reflect an arbitrary origin together with credentials?
    try:
        r = ctx.client.get(ctx.homepage.url, headers={"Origin": PROBE_ORIGIN}, max_bytes=2048,
                           insecure=ctx.cert_verify_failed, follow=False)
        acao = r.headers.get("access-control-allow-origin")
        acac = (r.headers.get("access-control-allow-credentials") or "").lower() == "true"
        facts["cors_allow_origin"] = acao
        if acao == PROBE_ORIGIN and acac:
            findings.append(_f(
                "cors_reflect_credentials", "CORS trusts any website with credentials", Severity.high,
                "Any site a logged-in user visits can read their data from this site.",
                evidence=f"Origin {PROBE_ORIGIN} was reflected with Allow-Credentials: true",
                fix="Only allow a fixed list of trusted origins.",
            ))
        elif acao == PROBE_ORIGIN:
            findings.append(_f(
                "cors_reflect", "CORS reflects any origin", Severity.low,
                "Other websites can read responses from this page.",
                fix="Only allow a fixed list of trusted origins.",
            ))
    except (httpx.HTTPError, FetchError, UnsafeTarget):
        pass

    return findings, facts
