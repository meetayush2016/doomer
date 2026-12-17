"""Offline unit tests: no network access needed."""

import httpx
import pytest

from scanner import scoring
from scanner.models import Finding, ModuleResult, Severity
from scanner.modules import components, email_dns, exposure, headers
from scanner.safety import UnsafeTarget, check_url, is_public_ip, normalize_url


# --- safety -----------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("example.com", "https://example.com/"),
    ("HTTP://Example.COM/path?q=1#frag", "http://example.com/path?q=1"),
    ("https://example.com:8443", "https://example.com:8443/"),
])
def test_normalize(raw, expected):
    assert normalize_url(raw) == expected


@pytest.mark.parametrize("raw", ["", "ftp://example.com", "https://user:pw@example.com", "javascript:alert(1)"])
def test_normalize_rejects(raw):
    with pytest.raises(UnsafeTarget):
        normalize_url(raw)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1",
                                "fd00::1", "::ffff:127.0.0.1", "100.64.0.1", "0.0.0.0"])
def test_private_ips_rejected(ip):
    assert not is_public_ip(ip)


def test_public_ip_ok():
    assert is_public_ip("93.184.215.14")
    assert is_public_ip("2606:4700:4700::1111")


@pytest.mark.parametrize("url", ["http://localhost/", "http://127.0.0.1/", "http://[::1]/",
                                 "http://169.254.169.254/latest/meta-data/"])
def test_check_url_blocks_local(url):
    with pytest.raises(UnsafeTarget):
        check_url(url)


def test_check_url_blocks_odd_ports():
    with pytest.raises(UnsafeTarget):
        check_url("http://93.184.215.14:22/")


def test_allow_private_permits_localhost():
    assert "127.0.0.1" in check_url("http://127.0.0.1:3000/", allow_private=True)


# --- headers ----------------------------------------------------------------

def _ids(findings):
    return {f.id for f in findings}


def test_bare_site_gets_header_findings():
    f, facts = headers.analyze_headers(httpx.Headers({"server": "Apache/2.4.49 (Unix)"}), is_https=True)
    assert {"headers.hsts_missing", "headers.csp_missing", "headers.clickjacking",
            "headers.nosniff_missing", "headers.version_disclosure"} <= _ids(f)


def test_hardened_site_is_clean():
    h = httpx.Headers({
        "strict-transport-security": "max-age=63072000; includeSubDomains",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "server": "cloudflare",
        "set-cookie": "sid=abc; Secure; HttpOnly; SameSite=Lax",
    })
    f, _ = headers.analyze_headers(h, is_https=True)
    assert f == []


def test_csp_unsafe_inline_and_cookies():
    h = httpx.Headers([
        ("content-security-policy", "script-src 'self' 'unsafe-inline'"),
        ("set-cookie", "PHPSESSID=x; path=/"),
        ("set-cookie", "theme=dark; Secure; SameSite=Lax"),
    ])
    ids = _ids(headers.analyze_headers(h, is_https=True)[0])
    assert {"headers.csp_unsafe_inline", "headers.cookie_httponly", "headers.cookie_secure"} <= ids


def test_csp_with_nonce_is_fine():
    h = httpx.Headers({"content-security-policy": "script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic'"})
    assert "headers.csp_unsafe_inline" not in _ids(headers.analyze_headers(h, is_https=True)[0])


# --- components -------------------------------------------------------------

def test_detect_libs_and_servers():
    html = """
    <meta name="generator" content="WordPress 5.2.1">
    <script src="/wp-includes/js/jquery/jquery.min.js?ver=1.12.4"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.11/lodash.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.min.js"></script>
    <script src="/js/jquery-ui-1.12.1.min.js"></script>
    """
    d = components.detect(httpx.Headers({"server": "nginx/1.14.0", "x-powered-by": "PHP/7.2.1"}),
                          html, "https://example.com/")
    assert d["libs"]["jquery"] == "1.12.4"
    assert d["libs"]["lodash"] == "4.17.11"
    assert d["libs"]["bootstrap"] == "4.3.1"
    assert d["libs"]["jquery-ui"] == "1.12.1"
    assert d["servers"]["nginx"][0] == "1.14.0"
    assert d["servers"]["PHP"][0] == "7.2.1"
    assert "WordPress" in d["tech"]


# --- exposure ---------------------------------------------------------------

def test_exposure_signatures():
    assert exposure._git(b"ref: refs/heads/main\n")
    assert not exposure._git(b"<html>Not found</html>")
    assert exposure._env(b"APP_KEY=base64:xyz\nDB_PASSWORD=hunter2\n")
    assert not exposure._env(b"<html><body>APP_KEY=1\nDB=2</body></html>")
    assert exposure._ds_store(b"\x00\x00\x00\x01Bud1\x00")


# --- email ------------------------------------------------------------------

def test_email_analysis():
    ids = _ids(email_dns.analyze([], [], has_mx=True, has_caa=False))
    assert ids == {"email.spf_missing", "email.dmarc_missing", "dns.caa_missing"}
    ids = _ids(email_dns.analyze(["v=spf1 +all"], ["v=DMARC1; p=none"], has_mx=True, has_caa=True))
    assert ids == {"email.spf_plus_all", "email.dmarc_none"}
    assert email_dns.analyze(["v=spf1 include:_spf.google.com -all"], ["v=DMARC1; p=reject"], True, True) == []


def test_candidate_domains():
    assert email_dns.candidate_domains("www.example.com") == ["example.com"]
    assert email_dns.candidate_domains("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]
    assert email_dns.candidate_domains("localhost") == ["localhost"]


# --- scoring ----------------------------------------------------------------

def _mod(*findings):
    return ModuleResult(module="test", ok=True, findings=list(findings))


def _finding(sev, **kw):
    return Finding(id="t", module="test", title=f"t-{sev}", severity=sev, description="d", **kw)


def test_clean_site_scores_two_years():
    s = scoring.compute([_mod()])
    assert s.risk == 0 and s.grade == "A" and s.days_estimate == 730


def test_more_findings_means_fewer_days():
    a = scoring.compute([_mod(_finding(Severity.medium))])
    b = scoring.compute([_mod(_finding(Severity.medium), _finding(Severity.high))])
    assert b.risk > a.risk and b.days_estimate < a.days_estimate


def test_kev_and_epss_weigh_more():
    plain = scoring.finding_points(_finding(Severity.high))
    assert scoring.finding_points(_finding(Severity.high, epss=0.9)) > plain
    assert scoring.finding_points(_finding(Severity.high, kev=True)) == plain * 2


def test_cap_applies():
    s = scoring.compute([_mod(_finding(Severity.critical, cap_days=3))])
    assert s.days_estimate <= 3 and s.risk >= scoring.CAPPED_MIN_RISK and s.capped_by


def test_failed_core_module_lowers_confidence():
    s = scoring.compute([ModuleResult(module="headers", ok=False, error="x")])
    assert s.confidence == "low"
