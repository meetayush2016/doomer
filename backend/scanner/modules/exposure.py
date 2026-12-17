"""Exposed sensitive files. A handful of GETs; findings require a content signature, so soft-404s don't count.
File contents are never stored: evidence describes what matched, not the data."""

from __future__ import annotations

import re
import time

import httpx

from ..context import ScanContext
from ..fetch import FetchError
from ..models import Finding, Severity
from ..safety import UnsafeTarget

NAME = "exposure"
ENV_LINE = re.compile(r"^[A-Z][A-Z0-9_]{2,}=\S+", re.M)


def _git(body: bytes) -> str | None:
    return "file starts with 'ref: refs/'" if body.startswith(b"ref: refs/") else None


def _env(body: bytes) -> str | None:
    text = body[:8192].decode("utf-8", errors="replace")
    if "<html" in text.lower():
        return None
    n = len(ENV_LINE.findall(text))
    return f"{n} KEY=value lines found (values not stored)" if n >= 2 else None


def _wpconfig(body: bytes) -> str | None:
    return "contains DB_PASSWORD definition (values not stored)" if b"DB_PASSWORD" in body else None


def _ds_store(body: bytes) -> str | None:
    return ".DS_Store magic bytes" if body[4:8] == b"Bud1" else None


def _server_status(body: bytes) -> str | None:
    return "Apache server-status page" if b"Apache Server Status" in body else None


def _phpinfo(body: bytes) -> str | None:
    return "phpinfo() output" if b"phpinfo()" in body and b"PHP Version" in body else None


# path, matcher, severity, title, description, fix, cap_days
CHECKS = [
    ("/.git/HEAD", _git, Severity.critical, "Git repository is publicly downloadable",
     "Anyone can reconstruct your source code, history and any secrets ever committed.",
     "Block access to /.git in the web server config and remove it from the web root.", 3),
    ("/.env", _env, Severity.critical, "Environment file with secrets is public",
     ".env files usually hold database passwords and API keys. Bots look for this file constantly.",
     "Remove .env from the web root, block dotfiles, and rotate every secret in it.", 3),
    ("/wp-config.php.bak", _wpconfig, Severity.critical, "WordPress config backup is public",
     "The backup contains database credentials in plain text.",
     "Delete the backup file and rotate the database password.", 3),
    ("/server-status", _server_status, Severity.medium, "Apache server-status is public",
     "Shows live requests, client IPs and internal URLs.",
     "Restrict /server-status to localhost.", None),
    ("/phpinfo.php", _phpinfo, Severity.medium, "phpinfo() page is public",
     "Reveals exact versions, paths and configuration that help attackers plan.",
     "Delete phpinfo.php.", None),
    ("/.DS_Store", _ds_store, Severity.low, ".DS_Store file is public",
     "Lists file names in the directory, which can reveal hidden files.",
     "Delete .DS_Store files and block dotfiles.", None),
]


def run(ctx: ScanContext):
    if not ctx.homepage:
        raise RuntimeError(ctx.homepage_error or "Homepage could not be fetched")
    findings: list[Finding] = []
    facts: dict = {"checked": [c[0] for c in CHECKS]}

    html = ctx.homepage.text
    if re.search(r"<title>\s*Index of /", html, re.I):
        findings.append(Finding(
            id="exposure.directory_listing", module=NAME, title="Directory listing is enabled",
            severity=Severity.medium, description="Visitors can browse every file in the folder.",
            fix="Disable directory indexes (nginx: autoindex off; Apache: Options -Indexes).",
        ))

    for path, matcher, sev, title, desc, fix, cap in CHECKS:
        try:
            r = ctx.client.get(ctx.origin + path, max_bytes=16384, follow=False, insecure=ctx.cert_verify_failed)
        except (httpx.HTTPError, FetchError, UnsafeTarget):
            continue
        if r.status == 200:
            evidence = matcher(r.content)
            if evidence:
                findings.append(Finding(
                    id=f"exposure.{path.strip('/').replace('/', '_').replace('.', '_')}", module=NAME,
                    title=title, severity=sev, description=desc, evidence=f"{path}: {evidence}",
                    fix=fix, cap_days=cap,
                ))
        time.sleep(0.15)  # be gentle

    try:
        r = ctx.client.get(ctx.origin + "/.well-known/security.txt", max_bytes=4096,
                           insecure=ctx.cert_verify_failed)
        facts["security_txt"] = r.status == 200 and b"contact:" in r.content.lower()
    except (httpx.HTTPError, FetchError, UnsafeTarget):
        facts["security_txt"] = False
    return findings, facts
