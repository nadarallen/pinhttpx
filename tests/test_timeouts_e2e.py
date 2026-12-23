from __future__ import annotations

import time
from typing import Any
from urllib.parse import quote

import anyio
import httpx
import pytest

from pinhttpx import Policy, SafeAsyncClient, SafeClient, TotalTimeoutError
from tests._fakes import (
    AsyncSlowConnectBackend,
    AsyncSlowResolver,
    SlowConnectBackend,
    SlowResolver,
)
from tests._servers import ServerInfo
from tests.conftest import run

pytestmark = pytest.mark.slow


def _loopback_policy(port: int, **overrides: Any) -> Policy:
    return Policy(allow_networks=["127.0.0.0/8"], allowed_ports={port}, **overrides)


def _chained_redirect_path(hops: int, delay: float) -> str:
    path = "/ok"
    for _ in range(hops):
        path = f"/redirect?d={delay}&to={quote(path, safe='')}"
    return path


def test_total_timeout_bounds_header_phase(mode: str, http_srv: ServerInfo) -> None:
    """FR-17 / M3 / T13"""
    policy = _loopback_policy(http_srv.port, total_timeout=1.0)
    started = time.monotonic()
    with pytest.raises(TotalTimeoutError):
        run(
            mode,
            policy,
            "GET",
            http_srv.url("/slowhdr?lines=8&every=0.5"),
            timeout=httpx.Timeout(2.0),
        )
    assert time.monotonic() - started < 1.5


def test_total_timeout_spans_redirect_chain(mode: str, http_srv: ServerInfo) -> None:
    """FR-17 / M3 / T13"""
    policy = _loopback_policy(http_srv.port, total_timeout=1.0)
    path = _chained_redirect_path(hops=4, delay=0.6)
    started = time.monotonic()
    with pytest.raises(TotalTimeoutError):
        run(
            mode,
            policy,
            "GET",
            http_srv.url(path),
            follow_redirects=True,
            timeout=httpx.Timeout(5.0),
        )
    assert time.monotonic() - started < 1.5


def test_total_timeout_bounds_body_drip(mode: str, http_srv: ServerInfo) -> None:
    """FR-17 / M3 / T13"""
    policy = _loopback_policy(http_srv.port, total_timeout=1.0)
    started = time.monotonic()
    with pytest.raises(TotalTimeoutError):
        run(
            mode,
            policy,
            "GET",
            http_srv.url("/drip?n=40&every=0.1"),
            timeout=httpx.Timeout(5.0),
        )
    assert time.monotonic() - started < 1.5


def test_total_timeout_bounds_connect_loop(mode: str) -> None:
    """FR-17 / M3 / T13"""
    policy = Policy(total_timeout=1.0)
    answers = [f"93.184.216.{i}" for i in range(1, 7)]
    inner = SlowConnectBackend(delay=0.5) if mode == "sync" else AsyncSlowConnectBackend(delay=0.5)
    started = time.monotonic()
    with pytest.raises((TotalTimeoutError, httpx.ConnectTimeout)):
        run(
            mode,
            policy,
            "GET",
            "http://slowconnect.test/ok",
            resolver_table={"slowconnect.test": answers},
            inner=inner,
            timeout=httpx.Timeout(5.0, connect=0.5),
        )
    assert time.monotonic() - started < 1.5
    assert len(inner.dials) <= 3


def test_total_timeout_bounds_dns(mode: str) -> None:
    """FR-17 / M3 / T13"""
    policy = Policy(total_timeout=1.0)
    resolver = SlowResolver(delay=3.0) if mode == "sync" else AsyncSlowResolver(delay=3.0)
    started = time.monotonic()
    with pytest.raises((TotalTimeoutError, httpx.ConnectTimeout)):
        run(
            mode,
            policy,
            "GET",
            "http://slowdns.test/ok",
            resolver=resolver,
            timeout=httpx.Timeout(5.0),
        )
    assert time.monotonic() - started < 1.5


@pytest.mark.filterwarnings(
    r"ignore:Exception ignored (in|while finalizing generator).*"
    r"(PoolByteStream|HTTP11ConnectionByteStream|AsyncHTTP11Connection\._receive_response_body)"
    r".*:pytest.PytestUnraisableExceptionWarning"
)
def test_streaming_body_respects_deadline_after_send_returns(
    mode: str,
    http_srv: ServerInfo,
) -> None:
    """FR-17 / M3 / T13"""
    policy = _loopback_policy(http_srv.port, total_timeout=1.0)
    url = http_srv.url("/drip?n=20&every=0.05")
    started = time.monotonic()

    def _drain_sync(resp: httpx.Response) -> None:
        for _ in resp.iter_raw():
            time.sleep(0.35)

    async def _drain_async(resp: httpx.Response) -> None:
        async for _ in resp.aiter_raw():
            await anyio.sleep(0.35)

    if mode == "sync":
        with (
            SafeClient(policy, timeout=httpx.Timeout(5.0)) as client,
            client.stream("GET", url) as resp,
            pytest.raises(TotalTimeoutError),
        ):
            _drain_sync(resp)
    else:

        async def _run() -> None:
            async with (
                SafeAsyncClient(policy, timeout=httpx.Timeout(5.0)) as client,
                client.stream("GET", url) as resp,
            ):
                with pytest.raises(TotalTimeoutError):
                    await _drain_async(resp)

        anyio.run(_run, backend=mode)

    assert time.monotonic() - started < 1.5


def test_fast_request_unaffected(mode: str, http_srv: ServerInfo) -> None:
    """FR-17 / ARCHITECTURE 5"""
    policy = _loopback_policy(http_srv.port, total_timeout=1.0)
    url = http_srv.url("/ok")

    if mode == "sync":
        with SafeClient(policy) as client:
            r1 = client.get(url)
            r2 = client.get(url)
    else:

        async def _run() -> tuple[httpx.Response, httpx.Response]:
            async with SafeAsyncClient(policy) as client:
                resp1 = await client.get(url)
                resp2 = await client.get(url)
                return resp1, resp2

        r1, r2 = anyio.run(_run, backend=mode)

    assert r1.status_code == 200
    assert r2.status_code == 200


def test_head_with_large_content_length_is_not_too_large(
    mode: str,
    http_srv: ServerInfo,
) -> None:
    """FR-18 / m1"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    resp = run(mode, policy, "HEAD", http_srv.url("/ok"))
    assert resp.status_code == 200
