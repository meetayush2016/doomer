"""HTTP fetching with per-hop target validation, a request budget and body size limits."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from . import __version__
from .safety import check_url

USER_AGENT = f"DaysUntilHacked/{__version__} (passive security scan; local demo)"
MAX_BODY = 1_500_000


class FetchError(RuntimeError):
    pass


@dataclass
class FetchResult:
    url: str
    status: int
    headers: httpx.Headers
    content: bytes
    history: list[tuple[int, str]] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")


class SafeClient:
    """Redirects are followed manually so every hop is re-validated against SSRF rules.

    Known gap: the hostname is resolved once for validation and again by httpx when
    connecting, so DNS rebinding is possible. Fine for a local demo; pin IPs in a custom
    transport before public deployment.
    """

    def __init__(self, allow_private: bool = False, timeout: float = 10.0, max_requests: int = 60):
        self.allow_private = allow_private
        self.max_requests = max_requests
        self._count = 0
        self._lock = threading.Lock()
        common = dict(timeout=timeout, follow_redirects=False, headers={"User-Agent": USER_AGENT})
        self._verified = httpx.Client(verify=True, **common)
        self._insecure = httpx.Client(verify=False, **common)

    @property
    def requests_made(self) -> int:
        return self._count

    def _spend(self) -> None:
        with self._lock:
            if self._count >= self.max_requests:
                raise FetchError("Request budget exhausted")
            self._count += 1

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        max_bytes: int = MAX_BODY,
        max_redirects: int = 5,
        insecure: bool = False,
        follow: bool = True,
    ) -> FetchResult:
        client = self._insecure if insecure else self._verified
        history: list[tuple[int, str]] = []
        for _ in range(max_redirects + 1):
            check_url(url, self.allow_private)
            self._spend()
            with client.stream("GET", url, headers=headers) as r:
                if follow and r.is_redirect and "location" in r.headers:
                    history.append((r.status_code, url))
                    url = urljoin(url, r.headers["location"])
                    continue
                body = bytearray()
                for chunk in r.iter_bytes():
                    body.extend(chunk)
                    if len(body) >= max_bytes:
                        break
                return FetchResult(str(r.url), r.status_code, r.headers, bytes(body[:max_bytes]), history)
        raise FetchError(f"Too many redirects (>{max_redirects})")

    def close(self) -> None:
        self._verified.close()
        self._insecure.close()
