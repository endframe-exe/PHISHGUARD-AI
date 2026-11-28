"""FastAPI application entrypoint with CORS and lightweight in-memory rate limiting."""

from __future__ import annotations

import os
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import router as api_router

_backend_dir = Path(__file__).resolve().parents[1]
for _env in (_backend_dir / ".env", _backend_dir.parent / ".env"):
    if _env.is_file():
        load_dotenv(dotenv_path=_env, override=False)

RATE_LIMITED_PREFIXES: tuple[str, ...] = (
    "/api/investigate",
    "/api/analyze/",
)


def _get_allowed_origins() -> list[str]:
    defaults = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
        "http://localhost:5175",
        "http://127.0.0.1:5175",
    ]
    configured: list[str] = []
    for var in ("FRONTEND_ORIGIN", "CORS_ALLOW_ORIGINS"):
        raw = os.getenv(var, "").strip()
        if raw:
            for item in raw.split(","):
                origin = item.strip().rstrip("/")
                if origin and origin not in defaults and origin not in configured:
                    configured.append(origin)
    return defaults + configured


class InMemoryRateLimiter:
    """Thread-safe sliding-window in-memory rate limiter for scan endpoints."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def is_allowed(
        self,
        client_key: str,
        *,
        max_requests: int,
        window_seconds: int,
    ) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._hits[client_key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - bucket[0])))
                return False, retry_after
            bucket.append(now)
            return True, 0


_RATE_LIMITER = InMemoryRateLimiter()


def reset_rate_limiter() -> None:
    """Reset in-memory rate-limit counters (useful for test isolation)."""
    _RATE_LIMITER.reset()


app = FastAPI(
    title="PhishGuard AI",
    description="Explainable phishing intelligence platform",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_allowed_origins(),
    allow_origin_regex=r"^chrome-extension://.*$",
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-User-Id"],
)


@app.middleware("http")
async def scan_rate_limit_middleware(request: Request, call_next):
    """Apply lightweight sliding-window rate limiting to public scan endpoints."""
    path = request.url.path
    if request.method == "POST" and any(path.startswith(p) for p in RATE_LIMITED_PREFIXES):
        max_req = int(os.getenv("RATE_LIMIT_REQUESTS", "60"))
        window_sec = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
        forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        client_ip = forwarded or (request.client.host if request.client else "unknown")
        allowed, retry_after = _RATE_LIMITER.is_allowed(
            client_ip,
            max_requests=max_req,
            window_seconds=window_sec,
        )
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded for scan endpoints. Please retry shortly."},
                headers={"Retry-After": str(retry_after)},
            )
    return await call_next(request)


app.include_router(api_router)


@app.get("/api/health")
async def health():
    return {
        "status": "healthy",
        "service": "PhishGuard AI",
        "version": "1.0.0",
    }
