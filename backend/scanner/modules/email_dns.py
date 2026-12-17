"""Email spoofing protection (SPF, DMARC) and DNS hygiene (CAA)."""

from __future__ import annotations

import dns.exception
import dns.resolver

from ..context import ScanContext
from ..models import Finding, Severity

NAME = "email_dns"


def _txt(resolver: dns.resolver.Resolver, name: str) -> list[str]:
    try:
        answers = resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    return [b"".join(r.strings).decode(errors="replace") for r in answers]


def _has(resolver: dns.resolver.Resolver, name: str, rtype: str) -> bool:
    try:
        resolver.resolve(name, rtype)
        return True
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return False


def email_domain(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


def analyze(spf: list[str], dmarc: list[str], has_mx: bool, has_caa: bool) -> list[Finding]:
    """Pure analysis over DNS records."""
    out: list[Finding] = []
    spoof_sev = Severity.medium if has_mx else Severity.low
    spf_records = [r for r in spf if r.lower().startswith("v=spf1")]
    if not spf_records:
        out.append(Finding(
            id="email.spf_missing", module=NAME, title="No SPF record", severity=spoof_sev,
            description="Anyone can send email that claims to come from this domain.",
            fix="Publish an SPF record listing your mail senders, ending in -all.",
        ))
    elif any(r.rstrip().endswith("+all") for r in spf_records):
        out.append(Finding(
            id="email.spf_plus_all", module=NAME, title="SPF allows every server (+all)",
            severity=Severity.high, description="The SPF record explicitly authorizes the whole internet.",
            evidence=spf_records[0], fix="Replace +all with -all or ~all.",
        ))

    dmarc_records = [r for r in dmarc if r.lower().startswith("v=dmarc1")]
    if not dmarc_records:
        out.append(Finding(
            id="email.dmarc_missing", module=NAME, title="No DMARC policy", severity=spoof_sev,
            description="Receivers have no instruction to reject spoofed mail, which makes phishing as this domain easy.",
            fix="Publish _dmarc TXT: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain",
        ))
    elif "p=none" in dmarc_records[0].replace(" ", "").lower():
        out.append(Finding(
            id="email.dmarc_none", module=NAME, title="DMARC is in monitor-only mode (p=none)",
            severity=Severity.low, description="Spoofed mail is reported but still delivered.",
            evidence=dmarc_records[0], fix="Move to p=quarantine, then p=reject.",
        ))
    if not has_caa:
        out.append(Finding(
            id="dns.caa_missing", module=NAME, title="No CAA record", severity=Severity.info,
            description="Any certificate authority may issue certificates for this domain.",
            fix="Add a CAA record naming the CA you use, e.g. 0 issue \"letsencrypt.org\".",
        ))
    return out


def candidate_domains(host: str) -> list[str]:
    """host, then each parent down to two labels: shop.eu.example.com -> [.., eu.example.com, example.com]."""
    labels = email_domain(host).split(".")
    return [".".join(labels[i:]) for i in range(0, max(1, len(labels) - 1))]


def pick_domain(resolver: dns.resolver.Resolver, host: str) -> str:
    """Use the closest domain that actually handles mail (has MX or SPF), else the host itself.
    Without a public-suffix list this can stop one level too high on e.g. .co.uk; good enough for now."""
    for name in candidate_domains(host):
        if _has(resolver, name, "MX") or any(t.lower().startswith("v=spf1") for t in _txt(resolver, name)):
            return name
    return email_domain(host)


def run(ctx: ScanContext):
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 6.0
    try:
        domain = pick_domain(resolver, ctx.host)
        spf = _txt(resolver, domain)
        dmarc = _txt(resolver, f"_dmarc.{domain}")
        has_mx = _has(resolver, domain, "MX")
        has_caa = _has(resolver, domain, "CAA")
    except dns.exception.Timeout as e:
        raise RuntimeError("DNS lookups timed out") from e
    facts = {"domain": domain, "has_mx": has_mx, "has_caa": has_caa,
             "spf": next((r for r in spf if r.lower().startswith("v=spf1")), None),
             "dmarc": next(iter(dmarc), None)}
    return analyze(spf, dmarc, has_mx, has_caa), facts
