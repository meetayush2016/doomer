"""Vulnerability intelligence: OSV (npm libraries), NVD (server software), EPSS and CISA KEV.

All calls fail soft: a lookup that errors returns nothing rather than breaking the scan.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

import httpx

CACHE_DIR = Path.home() / ".cache" / "days-until-hacked"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_URL = "https://api.osv.dev/v1/query"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
WP_VERSION_URL = "https://api.wordpress.org/core/version-check/1.7/"

SEV_ORDER = ["info", "low", "medium", "high", "critical"]
GHSA_SEV = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}


def _cached_json(client: httpx.Client, name: str, url: str, max_age: float) -> object | None:
    path = CACHE_DIR / name
    if path.exists() and time.time() - path.stat().st_mtime < max_age:
        try:
            return json.loads(path.read_text())
        except ValueError:
            pass
    try:
        r = client.get(url, timeout=20)
        r.raise_for_status()
        data = r.json()
    except (httpx.HTTPError, ValueError):
        return json.loads(path.read_text()) if path.exists() else None
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    return data


def kev_set(client: httpx.Client) -> set[str]:
    data = _cached_json(client, "kev.json", KEV_URL, 86400)
    if not isinstance(data, dict):
        return set()
    return {v["cveID"] for v in data.get("vulnerabilities", []) if "cveID" in v}


def epss_scores(client: httpx.Client, cves: list[str]) -> dict[str, float]:
    out: dict[str, float] = {}
    cves = sorted(set(cves))
    for i in range(0, len(cves), 50):
        try:
            r = client.get(EPSS_URL, params={"cve": ",".join(cves[i:i + 50])}, timeout=15)
            r.raise_for_status()
            for row in r.json().get("data", []):
                out[row["cve"]] = float(row["epss"])
        except (httpx.HTTPError, ValueError, KeyError):
            continue
    return out


def osv_npm(client: httpx.Client, package: str, version: str) -> list[dict]:
    """Return [{'id', 'cves', 'severity', 'summary'}] for an npm package version."""
    try:
        r = client.post(OSV_URL, json={"version": version, "package": {"name": package, "ecosystem": "npm"}},
                        timeout=15)
        r.raise_for_status()
        vulns = r.json().get("vulns", [])
    except (httpx.HTTPError, ValueError):
        return []
    out = []
    for v in vulns:
        sev = GHSA_SEV.get(str(v.get("database_specific", {}).get("severity", "")).upper(), "medium")
        cves = [a for a in [v.get("id", ""), *v.get("aliases", [])] if a.startswith("CVE-")]
        out.append({"id": v.get("id"), "cves": cves, "severity": sev, "summary": v.get("summary", "")})
    return out


def nvd_cpe(client: httpx.Client, cpe_prefix: str, version: str) -> list[dict]:
    """CVEs that NVD maps to an exact product version.

    Unauthenticated NVD takes 5-15 s per call and is rate-limited, so results are cached for a
    week. Set NVD_API_KEY for faster, higher-limit access.
    """
    cpe = f"{cpe_prefix}:{version}:*:*:*:*:*:*:*"
    cache = CACHE_DIR / "nvd" / (re.sub(r"[^A-Za-z0-9._-]", "_", cpe) + ".json")
    if cache.exists() and time.time() - cache.stat().st_mtime < 7 * 86400:
        try:
            return json.loads(cache.read_text())
        except ValueError:
            pass
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}
    try:
        r = client.get(NVD_URL, params={"cpeName": cpe, "resultsPerPage": 200}, headers=headers, timeout=45)
        if r.status_code == 404:
            return []
        r.raise_for_status()
        items = r.json().get("vulnerabilities", [])
    except (httpx.HTTPError, ValueError):
        return []
    out = []
    for item in items:
        cve = item.get("cve", {})
        sev = "medium"
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                m = metrics[key][0]
                base = m.get("cvssData", {}).get("baseSeverity") or m.get("baseSeverity")
                if base:
                    sev = base.lower()
                break
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        out.append({"id": cve.get("id"), "cves": [cve.get("id")], "severity": sev, "summary": desc[:200]})
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(out))
    return out


def latest_wordpress(client: httpx.Client) -> str | None:
    data = _cached_json(client, "wp-version.json", WP_VERSION_URL, 86400)
    try:
        return data["offers"][0]["current"]  # type: ignore[index]
    except (TypeError, KeyError, IndexError):
        return None


def max_severity(sevs: list[str]) -> str:
    return max(sevs, key=SEV_ORDER.index) if sevs else "info"
