from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from .fetch import FetchResult, SafeClient


@dataclass
class ScanContext:
    url: str
    host: str
    ips: list[str]
    client: SafeClient
    intel: httpx.Client  # for fixed third-party APIs (OSV, NVD, EPSS, KEV, InternetDB)
    homepage: FetchResult | None = None
    homepage_error: str | None = None
    cert_verify_failed: bool = False
    allow_private: bool = False
    shared: dict = field(default_factory=dict)

    @property
    def scheme(self) -> str:
        return urlsplit(self.url).scheme

    @property
    def port(self) -> int | None:
        return urlsplit(self.url).port

    @property
    def origin(self) -> str:
        p = urlsplit(self.homepage.url if self.homepage else self.url)
        return f"{p.scheme}://{p.netloc}"

    @property
    def is_https(self) -> bool:
        return urlsplit(self.homepage.url if self.homepage else self.url).scheme == "https"
