"""HTTP API. Run locally: uvicorn scanner.api:app --host 127.0.0.1 --port 8000"""

from __future__ import annotations

import json
import queue
import threading
import time
from collections import defaultdict, deque

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from . import __version__
from .ai import AIResult, explain
from .engine import ScanFailed, scan
from .models import ScanReport
from .modules import ALL_MODULES
from .safety import UnsafeTarget

app = FastAPI(title="Days Until Hacked", version=__version__)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],  # Next.js dev server
    allow_methods=["GET", "POST"],
    allow_headers=["content-type"],
)

RATE_LIMIT = 5          # scans per client per window
RATE_WINDOW = 60.0      # seconds
MAX_CONCURRENT = 3
_hits: dict[str, deque[float]] = defaultdict(deque)
_lock = threading.Lock()
_slots = threading.BoundedSemaphore(MAX_CONCURRENT)


class ScanRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    ai: bool = Field(default=False, description="Add a Claude-written explanation")


class ScanResponse(ScanReport):
    ai: AIResult | None = None


def _rate_limit(client: str) -> None:
    now = time.monotonic()
    with _lock:
        q = _hits[client]
        while q and now - q[0] > RATE_WINDOW:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            raise HTTPException(429, f"Rate limit: {RATE_LIMIT} scans per minute")
        q.append(now)


@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "version": __version__}


@app.post("/api/scan", response_model=ScanResponse)
def run_scan(body: ScanRequest, request: Request) -> ScanResponse:
    _rate_limit(request.client.host if request.client else "unknown")
    if not _slots.acquire(blocking=False):
        raise HTTPException(503, "Scanner busy, try again in a moment")
    try:
        report = scan(body.url, allow_private=False)  # the API never scans private targets
        return ScanResponse(**report.model_dump(), ai=explain(report) if body.ai else None)
    except UnsafeTarget as e:
        raise HTTPException(400, str(e)) from e
    except ScanFailed as e:
        raise HTTPException(502, str(e)) from e
    finally:
        _slots.release()


def _sse(event: str, data: object) -> str:
    payload = data.model_dump_json() if isinstance(data, BaseModel) else json.dumps(data)
    return f"event: {event}\ndata: {payload}\n\n"


@app.post("/api/scan/stream")
def stream_scan(body: ScanRequest, request: Request) -> StreamingResponse:
    """Server-sent events: `module` as each module finishes, then `report`, then `ai`
    (when requested), then `done`. Failures arrive as an `error` event."""
    _rate_limit(request.client.host if request.client else "unknown")
    if not _slots.acquire(blocking=False):
        raise HTTPException(503, "Scanner busy, try again in a moment")

    events: queue.Queue[str | None] = queue.Queue()

    def worker() -> None:
        try:
            events.put(_sse("start", {"url": body.url, "modules": [m.NAME for m in ALL_MODULES]}))
            report = scan(body.url, allow_private=False, progress=lambda m: events.put(_sse("module", m)))
            events.put(_sse("report", report))
            if body.ai:
                events.put(_sse("ai", explain(report)))
            events.put(_sse("done", {}))
        except UnsafeTarget as e:
            events.put(_sse("error", {"kind": "refused", "detail": str(e)}))
        except ScanFailed as e:
            events.put(_sse("error", {"kind": "unreachable", "detail": str(e)}))
        except Exception as e:  # noqa: BLE001
            events.put(_sse("error", {"kind": "internal", "detail": type(e).__name__}))
        finally:
            _slots.release()
            events.put(None)

    threading.Thread(target=worker, daemon=True).start()

    def gen():
        while (item := events.get()) is not None:
            yield item

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
