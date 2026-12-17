from __future__ import annotations

import socket
import threading
import time

import anyio
import httpcore
import pytest

from pinhttpx import AsyncResolver, Resolver
from pinhttpx._resolve import (
    resolve_bounded,
    resolve_bounded_async,
    system_async_resolver,
    system_resolver,
)
from tests._fakes import AsyncSlowResolver, SlowResolver, async_fake_resolver, fake_resolver


def test_resolver_types_exported() -> None:
    """ARCHITECTURE 3.3"""
    sync_fn: Resolver = system_resolver
    async_fn: AsyncResolver = system_async_resolver
    assert callable(sync_fn)
    assert callable(async_fn)


def test_system_resolver_localhost() -> None:
    """FR-05"""
    addrs = system_resolver("localhost", 80)
    assert "127.0.0.1" in addrs or "::1" in addrs


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_system_async_resolver_localhost(backend: str) -> None:
    """FR-05 / NFR-03"""

    async def _run() -> list[str]:
        return list(await system_async_resolver("localhost", 80))

    addrs = anyio.run(_run, backend=backend)
    assert "127.0.0.1" in addrs or "::1" in addrs


def test_resolve_bounded_returns_result() -> None:
    """FR-05"""
    resolver = fake_resolver({"example.test": ["93.184.216.34", "2606:2800:220:1::"]})
    result = resolve_bounded(resolver, "example.test", 443, timeout=1.0)
    assert list(result) == ["93.184.216.34", "2606:2800:220:1::"]
    assert resolver.calls["example.test"] == 1


def test_resolve_bounded_times_out() -> None:
    """FR-17 / M3"""
    resolver = SlowResolver(delay=2.0)
    started = time.monotonic()
    with pytest.raises(httpcore.ConnectTimeout, match="timed out"):
        resolve_bounded(resolver, "slow.test", 80, timeout=0.2)
    elapsed = time.monotonic() - started
    assert elapsed < 0.5


def test_resolve_bounded_maps_gaierror() -> None:
    """FR-05"""

    def _failing(host: str, port: int) -> list[str]:
        raise socket.gaierror("name or service not known")

    with pytest.raises(httpcore.ConnectError, match="DNS resolution failed"):
        resolve_bounded(_failing, "missing.test", 80, timeout=1.0)

    with pytest.raises(httpcore.ConnectError, match="DNS resolution failed"):
        resolve_bounded(_failing, "missing.test", 80, timeout=None)


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_resolve_bounded_async_returns_result_and_maps_gaierror(backend: str) -> None:
    """FR-05 / NFR-03"""
    ok_resolver = async_fake_resolver({"example.test": ["93.184.216.34"]})

    async def _failing(host: str, port: int) -> list[str]:
        raise socket.gaierror("name or service not known")

    async def _run() -> None:
        res = await resolve_bounded_async(ok_resolver, "example.test", 80, timeout=1.0)
        assert list(res) == ["93.184.216.34"]
        with pytest.raises(httpcore.ConnectError, match="DNS resolution failed"):
            await resolve_bounded_async(_failing, "missing.test", 80, timeout=1.0)

    anyio.run(_run, backend=backend)


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_resolve_bounded_async_times_out(backend: str) -> None:
    """FR-17 / M3 / NFR-03"""
    resolver = AsyncSlowResolver(delay=2.0)

    async def _run() -> None:
        with pytest.raises(httpcore.ConnectTimeout, match="timed out"):
            await resolve_bounded_async(resolver, "slow.test", 80, timeout=0.2)

    started = time.monotonic()
    anyio.run(_run, backend=backend)
    elapsed = time.monotonic() - started
    assert elapsed < 0.5


def test_resolve_bounded_none_timeout_inline() -> None:
    """FR-05"""
    caller_tid = threading.get_ident()
    seen_tids: list[int] = []

    def _recording(host: str, port: int) -> list[str]:
        seen_tids.append(threading.get_ident())
        return ["93.184.216.34"]

    result = resolve_bounded(_recording, "inline.test", 80, timeout=None)
    assert list(result) == ["93.184.216.34"]
    assert seen_tids == [caller_tid]


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_resolve_bounded_non_positive_timeout_fails_immediately(backend: str) -> None:
    """FR-17 / M3"""
    sync_resolver = fake_resolver({"example.test": ["93.184.216.34"]})
    with pytest.raises(httpcore.ConnectTimeout):
        resolve_bounded(sync_resolver, "example.test", 80, timeout=0.0)
    assert sync_resolver.calls["example.test"] == 0

    async_resolver = async_fake_resolver({"example.test": ["93.184.216.34"]})

    async def _run() -> None:
        with pytest.raises(httpcore.ConnectTimeout):
            await resolve_bounded_async(async_resolver, "example.test", 80, timeout=0.0)

    anyio.run(_run, backend=backend)
    assert async_resolver.calls["example.test"] == 0
