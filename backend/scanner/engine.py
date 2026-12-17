"""Scan orchestration: validate target, fetch homepage, run modules in parallel, score."""

from __future__ import annotations

import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from . import scoring
from .context import ScanContext
from .fetch import USER_AGENT, FetchError, SafeClient
from .models import ModuleResult, ScanReport
from .modules import ALL_MODULES
from .safety import UnsafeTarget, check_url, normalize_url

DISCLAIMER = (
    "Passive scan only: a few ordinary requests plus public data. The days figure is a heuristic "
    "estimate for awareness, not a prediction or a penetration test. Only scan sites you own or "
    "are authorized to assess."
)

ProgressFn = Callable[[ModuleResult], None]


class ScanFailed(RuntimeError):
    """The target could not be scanned (e.g. it did not respond)."""


def _run_module(mod, ctx: ScanContext) -> ModuleResult:
    t0 = time.monotonic()
    try:
        findings, facts = mod.run(ctx)
        return ModuleResult(module=mod.NAME, ok=True, findings=findings, facts=facts,
                            duration_ms=int((time.monotonic() - t0) * 1000))
    except Exception as e:  # noqa: BLE001 - a broken module must not break the scan
        return ModuleResult(module=mod.NAME, ok=False, error=f"{type(e).__name__}: {e}"[:300],
                            duration_ms=int((time.monotonic() - t0) * 1000))


def _fetch_homepage(ctx: ScanContext) -> None:
    try:
        ctx.homepage = ctx.client.get(ctx.url)
        return
    except httpx.ConnectError as e:
        if "CERTIFICATE_VERIFY_FAILED" not in str(e) and "certificate" not in str(e).lower():
            ctx.homepage_error = f"Could not connect: {e}"
            return
    except (httpx.HTTPError, FetchError) as e:
        ctx.homepage_error = f"{type(e).__name__}: {e}"
        return
    # Certificate problem: keep scanning without verification; the tls module reports it.
    ctx.cert_verify_failed = True
    try:
        ctx.homepage = ctx.client.get(ctx.url, insecure=True)
    except (httpx.HTTPError, FetchError) as e:
        ctx.homepage_error = f"{type(e).__name__}: {e}"


def dedupe_cves(results: list[ModuleResult]) -> None:
    """Shodan's per-IP CVEs often repeat what the components module already matched from the
    server banner. Keep each CVE once (in components) so it isn't scored twice."""
    seen = {c for r in results if r.module == "components" for f in r.findings for c in f.cves}
    for r in results:
        if r.module != "intel":
            continue
        kept = []
        for f in r.findings:
            if f.id == "intel.shodan_vulns" and seen:
                rest = [c for c in f.cves if c not in seen]
                if not rest:
                    continue
                f.cves = rest
                f.title = f"Shodan associates {len(rest)} more CVEs with this IP" + (
                    " (incl. actively exploited)" if f.kev else "")
                f.evidence = ", ".join(rest[:8])
            kept.append(f)
        r.findings = kept


def scan(raw_url: str, *, allow_private: bool = False, progress: ProgressFn | None = None) -> ScanReport:
    started = datetime.now(timezone.utc)
    t0 = time.monotonic()
    url = normalize_url(raw_url)
    ips = check_url(url, allow_private)  # raises UnsafeTarget
    host = urlsplit(url).hostname or ""

    client = SafeClient(allow_private=allow_private)
    intel = httpx.Client(timeout=20, headers={"User-Agent": USER_AGENT}, follow_redirects=True)
    ctx = ScanContext(url=url, host=host, ips=ips, client=client, intel=intel, allow_private=allow_private)
    try:
        _fetch_homepage(ctx)
        if ctx.homepage is None:
            # Scoring an unreachable site would produce a misleading number.
            raise ScanFailed(f"Could not load {url}: {ctx.homepage_error}")
        results: list[ModuleResult] = []
        with ThreadPoolExecutor(max_workers=len(ALL_MODULES)) as pool:
            futures = [pool.submit(_run_module, m, ctx) for m in ALL_MODULES]
            for fut in as_completed(futures):
                res = fut.result()
                results.append(res)
                if progress:
                    progress(res)
    finally:
        client.close()
        intel.close()

    order = {m.NAME: i for i, m in enumerate(ALL_MODULES)}
    results.sort(key=lambda r: order[r.module])
    dedupe_cves(results)
    return ScanReport(
        target=url,
        final_url=ctx.homepage.url if ctx.homepage else None,
        host=host,
        ip_addresses=ips,
        started_at=started,
        duration_ms=int((time.monotonic() - t0) * 1000),
        mode="passive",
        requests_made=client.requests_made,
        modules=results,
        score=scoring.compute(results),
        disclaimer=DISCLAIMER,
    )


__all__ = ["scan", "ScanFailed", "UnsafeTarget", "DISCLAIMER"]
