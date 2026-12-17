"""TLS checks: certificate validity and expiry, negotiated protocol, legacy protocol support."""

from __future__ import annotations

import socket
import ssl
import time

from ..context import ScanContext
from ..models import Finding, Severity

NAME = "tls"


def _f(id_: str, title: str, sev: Severity, desc: str, **kw) -> Finding:
    return Finding(id=f"tls.{id_}", module=NAME, title=title, severity=sev, description=desc, **kw)


def _handshake(ip: str, host: str, port: int, context: ssl.SSLContext, timeout: float = 8.0):
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as s:
            return s.version(), s.getpeercert(), s.getpeercert(binary_form=True), s.cipher()


def _legacy_probe(ip: str, host: str, port: int) -> str:
    """Return 'accepted', 'rejected' or 'unsupported' (local OpenSSL can't offer TLS<1.2)."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return "unsupported"
    try:
        _handshake(ip, host, port, ctx, timeout=5.0)
        return "accepted"
    except ssl.SSLError as e:
        if "NO_PROTOCOLS_AVAILABLE" in str(e) or "no protocols available" in str(e).lower():
            return "unsupported"
        return "rejected"
    except OSError:
        return "rejected"


def run(ctx: ScanContext):
    findings: list[Finding] = []
    facts: dict = {}
    port = ctx.port if ctx.scheme == "https" and ctx.port else 443
    ip = ctx.ips[0]

    try:
        version, cert, _, cipher = _handshake(ip, ctx.host, port, ssl.create_default_context())
        facts["certificate_valid"] = True
    except ssl.SSLCertVerificationError as e:
        facts["certificate_valid"] = False
        expired = "expired" in (e.verify_message or str(e)).lower()
        if not expired:  # expiry gets its own, more specific finding below
            findings.append(_f(
                "cert_invalid", "TLS certificate is not trusted", Severity.high,
                "Browsers show a warning, and users trained to click through warnings are easy to "
                "intercept with a fake certificate.",
                evidence=e.verify_message or str(e),
                fix="Install a valid certificate for this hostname (Let's Encrypt is free) and include the full chain.",
            ))
        ctx_nv = ssl.create_default_context()
        ctx_nv.check_hostname = False
        ctx_nv.verify_mode = ssl.CERT_NONE
        try:
            version, _, der, cipher = _handshake(ip, ctx.host, port, ctx_nv)
            cert = _decode_der(der)
        except OSError as e2:
            facts["error"] = str(e2)
            return findings, facts
    except (OSError, ssl.SSLError) as e:
        facts["https_available"] = False
        findings.append(_f(
            "no_https", "HTTPS is not available", Severity.high,
            "Traffic is sent in plain text, so anyone on the network path can read or change it.",
            evidence=f"TLS connection to port {port} failed: {e}",
            fix="Serve the site over HTTPS and redirect all HTTP traffic to it.",
        ))
        return findings, facts

    facts["https_available"] = True
    facts["protocol"] = version
    facts["cipher"] = cipher[0] if cipher else None

    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(_f(
            "old_protocol", f"Server negotiated outdated {version}", Severity.high,
            "Old TLS versions have known weaknesses and are disabled by modern browsers.",
            fix="Enable TLS 1.2 and 1.3 only.",
        ))

    if cert and cert.get("notAfter"):
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
        days_left = int((expires - time.time()) // 86400)
        facts["cert_expires_in_days"] = days_left
        facts["cert_issuer"] = _issuer(cert)
        if days_left < 0:
            findings.append(_f(
                "cert_expired", "TLS certificate has expired", Severity.critical,
                f"The certificate expired {-days_left} days ago.",
                fix="Renew the certificate and automate renewal (e.g. certbot or your CDN).",
            ))
        elif days_left < 14:
            findings.append(_f(
                "cert_expiring", f"TLS certificate expires in {days_left} days", Severity.medium,
                "An expired certificate takes the site down for most visitors.",
                fix="Renew now and automate renewal.",
            ))

    legacy = _legacy_probe(ip, ctx.host, port)
    facts["legacy_tls"] = legacy
    if legacy == "accepted":
        findings.append(_f(
            "legacy_accepted", "Server still accepts TLS 1.0/1.1", Severity.medium,
            "Attackers can try to force a downgrade to these weaker protocols.",
            fix="Set the minimum TLS version to 1.2 in your server or CDN settings.",
        ))
    return findings, facts


def _issuer(cert: dict) -> str | None:
    for rdn in cert.get("issuer", ()):
        for k, v in rdn:
            if k in ("organizationName", "commonName"):
                return v
    return None


def _decode_der(der: bytes) -> dict:
    """Best effort: getpeercert() is empty without verification, so read notAfter from PEM via a temp file."""
    import os
    import tempfile

    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write(pem)
        path = f.name
    try:
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:
        return {}
    finally:
        os.unlink(path)
