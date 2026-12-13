"""Security tests for in-process API rate limiting."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from sentinel.api.app import create_app
from sentinel.api.rate_limit import RateLimitMiddleware, SlidingWindowRateLimiter
from sentinel.core.config import SentinelConfig


def test_sliding_window_rate_limiter_enforces_limit() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60.0)
    assert limiter.allow("127.0.0.1") == (True, 2, 0)
    assert limiter.allow("127.0.0.1") == (True, 1, 0)
    assert limiter.allow("127.0.0.1") == (True, 0, 0)
    allowed, remaining, retry_after = limiter.allow("127.0.0.1")
    assert allowed is False
    assert remaining == 0
    assert retry_after >= 1


def test_rate_limit_middleware_returns_429_when_exceeded() -> None:
    app = FastAPI()
    app.add_middleware(RateLimitMiddleware, max_requests=2, window_seconds=60.0)

    @app.get("/api/v1/ping")
    def ping() -> dict[str, str]:
        return {"ok": "true"}

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"ok": "true"}

    client = TestClient(app)

    r1 = client.get("/api/v1/ping")
    assert r1.status_code == 200
    assert r1.headers["X-RateLimit-Limit"] == "2"
    assert r1.headers["X-RateLimit-Remaining"] == "1"

    r2 = client.get("/api/v1/ping")
    assert r2.status_code == 200
    assert r2.headers["X-RateLimit-Remaining"] == "0"

    r3 = client.get("/api/v1/ping")
    assert r3.status_code == 429
    assert int(r3.headers["Retry-After"]) >= 1
    assert r3.json()["detail"] == "rate limit exceeded; retry later"

    # Non-/api/ paths bypass API rate limiting
    assert client.get("/healthz").status_code == 200


def test_create_app_includes_rate_limit_headers(tmp_path: Path) -> None:
    app = create_app(SentinelConfig(data_dir=tmp_path))
    client = TestClient(app)
    resp = client.get("/api/v1/system/health")
    assert resp.status_code == 200
    assert resp.headers["X-RateLimit-Limit"] == "120"
    assert int(resp.headers["X-RateLimit-Remaining"]) == 119


def test_forwarded_header_spoofing_does_not_bypass_rate_limit() -> None:
    app = FastAPI()
    app.add_middleware(RateLimitMiddleware, max_requests=2, window_seconds=60.0)

    @app.get("/api/v1/ping")
    def ping() -> dict[str, str]:
        return {"ok": "true"}

    client = TestClient(app)
    assert client.get("/api/v1/ping", headers={"X-Forwarded-For": "1.2.3.4"}).status_code == 200
    assert client.get("/api/v1/ping", headers={"X-Forwarded-For": "5.6.7.8"}).status_code == 200
    r3 = client.get("/api/v1/ping", headers={"X-Forwarded-For": "9.10.11.12"})
    assert r3.status_code == 429


def test_concurrent_rate_limiter_thread_safety() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60.0)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: limiter.allow("client-a")[0], range(25)))
    assert results.count(True) == 10
    assert results.count(False) == 15


def test_rate_limiter_evicts_clients_beyond_max_clients() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60.0, max_clients=3)
    limiter.allow("c1")
    limiter.allow("c2")
    limiter.allow("c3")
    limiter.allow("c4")
    assert len(limiter._hits) <= 3
