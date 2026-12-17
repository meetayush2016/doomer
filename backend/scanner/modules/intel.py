"""Passive internet-exposure intel from Shodan InternetDB (free, no key). No packets go to the target."""

from __future__ import annotations

import httpx

from .. import vulndb
from ..context import ScanContext
from ..models import Finding, Severity
from ..safety import is_public_ip

NAME = "intel"
INTERNETDB = "https://internetdb.shodan.io/{ip}"

RISKY_PORTS = {
    23: ("Telnet", Severity.high), 21: ("FTP", Severity.medium), 445: ("SMB", Severity.high),
    3389: ("Remote Desktop", Severity.high), 5900: ("VNC", Severity.high),
    3306: ("MySQL", Severity.high), 5432: ("PostgreSQL", Severity.high), 1433: ("MS SQL", Severity.high),
    6379: ("Redis", Severity.critical), 27017: ("MongoDB", Severity.critical),
    9200: ("Elasticsearch", Severity.critical), 11211: ("Memcached", Severity.high),
    2375: ("Docker API", Severity.critical), 5601: ("Kibana", Severity.medium),
}
CRITICAL_CAP = 5


def run(ctx: ScanContext):
    ip = next((i for i in ctx.ips if is_public_ip(i)), None)
    if not ip:
        return [], {"skipped": "no public IP"}
    try:
        r = ctx.intel.get(INTERNETDB.format(ip=ip), timeout=10)
        if r.status_code == 404:
            return [], {"ip": ip, "indexed": False}
        r.raise_for_status()
        data = r.json()
    except (httpx.HTTPError, ValueError) as e:
        raise RuntimeError(f"InternetDB lookup failed: {type(e).__name__}") from e

    ports = sorted(data.get("ports", []))
    tags = data.get("tags", [])
    facts = {"ip": ip, "indexed": True, "open_ports": ports, "tags": tags,
             "hostnames": data.get("hostnames", [])[:10]}
    findings: list[Finding] = []

    for port in ports:
        if port in RISKY_PORTS:
            svc, sev = RISKY_PORTS[port]
            findings.append(Finding(
                id=f"intel.port_{port}", module=NAME, title=f"{svc} (port {port}) is reachable from the internet",
                severity=sev,
                description=f"{svc} should not face the internet. Bots scan every IPv4 address for it continuously.",
                evidence=f"Shodan InternetDB lists port {port} open on {ip}",
                fix=f"Firewall port {port} to trusted IPs only, or put it behind a VPN.",
                cap_days=CRITICAL_CAP if sev == Severity.critical else None,
            ))

    vulns = data.get("vulns", [])
    if vulns and "cdn" not in tags:
        kev = vulndb.kev_set(ctx.intel)
        epss = vulndb.epss_scores(ctx.intel, vulns[:100])
        in_kev = [c for c in vulns if c in kev]
        findings.append(Finding(
            id="intel.shodan_vulns", module=NAME,
            title=f"Shodan associates {len(vulns)} CVEs with this IP" + (" (incl. actively exploited)" if in_kev else ""),
            severity=Severity.high if in_kev else Severity.medium,
            description="Matched from service banners on this IP. These are unverified, but they are what "
                        "automated attackers see first.",
            evidence=", ".join((in_kev or vulns)[:8]),
            fix="Patch the services on this host, or hide their version banners.",
            cves=sorted(vulns)[:50], epss=max(epss.values(), default=None), kev=bool(in_kev),
            cap_days=14 if in_kev else None,
        ))
    return findings, facts
