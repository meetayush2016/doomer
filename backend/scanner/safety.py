"""Target validation: only public http(s) hosts, no SSRF into private networks."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit

ALLOWED_PORTS = {None, 80, 443, 8080, 8443}


class UnsafeTarget(ValueError):
    """The URL is malformed or points somewhere we refuse to scan."""


def normalize_url(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise UnsafeTarget("Empty URL")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise UnsafeTarget(f"Only http and https are supported, got {parts.scheme!r}")
    if parts.username or parts.password:
        raise UnsafeTarget("URLs with embedded credentials are not allowed")
    if not parts.hostname:
        raise UnsafeTarget("URL has no hostname")
    netloc = parts.hostname.lower().rstrip(".")
    if ":" in netloc:  # IPv6 literal
        netloc = f"[{netloc}]"
    try:
        port = parts.port
    except ValueError as e:
        raise UnsafeTarget(f"Invalid port in URL: {e}") from e
    if port:
        netloc += f":{port}"
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))


def is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise UnsafeTarget(f"Could not resolve {host}: {e.strerror}") from e
    ips: list[str] = []
    for info in infos:
        ip = info[4][0].split("%")[0]
        if ip not in ips:
            ips.append(ip)
    return ips


def check_url(url: str, allow_private: bool = False) -> list[str]:
    """Validate a URL and return the IPs its host resolves to.

    Every resolved address must be public unless allow_private is set (CLI-only,
    for scanning your own local test apps such as OWASP Juice Shop).
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise UnsafeTarget(f"Not an http(s) URL: {url}")
    if not allow_private and parts.port not in ALLOWED_PORTS:
        raise UnsafeTarget(f"Port {parts.port} is not allowed (80, 443, 8080, 8443 only)")
    ips = resolve(parts.hostname)
    if not ips:
        raise UnsafeTarget(f"{parts.hostname} has no addresses")
    if not allow_private:
        bad = [ip for ip in ips if not is_public_ip(ip)]
        if bad:
            raise UnsafeTarget(
                f"{parts.hostname} resolves to a non-public address ({', '.join(bad)}); refusing to scan"
            )
    return ips
