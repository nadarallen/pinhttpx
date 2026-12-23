from __future__ import annotations

import socket
from collections import Counter
from typing import Any

import anyio
import httpx
import pytest

from pinhttpx import (
    BlockedAddressError,
    Policy,
    SafeAsyncClient,
    SafeAsyncNetworkBackend,
    SafeAsyncTransport,
    SafeClient,
    SafeNetworkBackend,
    SafeTransport,
)
from tests._fakes import (
    AsyncFakeResolver,
    AsyncFlipResolver,
    AsyncRecordingBackend,
    FakeResolver,
    FlipResolver,
    RecordingBackend,
)
from tests._servers import ServerInfo
from tests.conftest import run


def _loopback_policy(port: int) -> Policy:
    return Policy(allow_networks=["127.0.0.0/8"], allowed_ports={port})


def _attach_inner(
    client: SafeClient | SafeAsyncClient,
    inner: RecordingBackend | AsyncRecordingBackend,
) -> None:
    transport = client._transport
    assert isinstance(transport, (SafeTransport, SafeAsyncTransport))
    backend = transport._pool._network_backend
    if isinstance(backend, SafeNetworkBackend):
        assert isinstance(inner, RecordingBackend)
        backend._inner = inner
    else:
        assert isinstance(backend, SafeAsyncNetworkBackend)
        assert isinstance(inner, AsyncRecordingBackend)
        backend._inner = inner


def test_resolver_called_once_per_connection(mode: str, http_srv: ServerInfo) -> None:
    """FR-05 / T7"""
    policy = _loopback_policy(http_srv.port)
    url = f"http://rebind.test:{http_srv.port}/ok"

    if mode == "sync":
        sync_resolver = FlipResolver(first=["127.0.0.1"], second=["10.0.0.1"])
        resolver: FlipResolver | AsyncFlipResolver = sync_resolver
        inner: RecordingBackend | AsyncRecordingBackend = RecordingBackend()
        with SafeClient(policy, resolver=sync_resolver) as client:
            _attach_inner(client, inner)
            r1 = client.get(url)
            r2 = client.get(url)
    else:
        async_resolver = AsyncFlipResolver(first=["127.0.0.1"], second=["10.0.0.1"])
        resolver = async_resolver
        inner = AsyncRecordingBackend()

        async def _run() -> tuple[httpx.Response, httpx.Response]:
            async with SafeAsyncClient(policy, resolver=async_resolver) as client:
                _attach_inner(client, inner)
                resp1 = await client.get(url)
                resp2 = await client.get(url)
                return resp1, resp2

        r1, r2 = anyio.run(_run, backend=mode)

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert resolver.calls == Counter({"rebind.test": 1})
    assert len(inner.dials) == 1


def test_rebind_on_new_connection_blocked(mode: str, http_srv: ServerInfo) -> None:
    """FR-05 / T7"""
    policy = _loopback_policy(http_srv.port)
    limits = httpx.Limits(max_keepalive_connections=0)
    url = f"http://rebind.test:{http_srv.port}/ok"

    if mode == "sync":
        sync_resolver = FlipResolver(first=["127.0.0.1"], second=["10.0.0.1"])
        resolver: FlipResolver | AsyncFlipResolver = sync_resolver
        inner: RecordingBackend | AsyncRecordingBackend = RecordingBackend()
        with SafeClient(policy, resolver=sync_resolver, limits=limits) as client:
            _attach_inner(client, inner)
            r1 = client.get(url)
            with pytest.raises(BlockedAddressError) as exc_info:
                client.get(url)
            assert exc_info.value.address == "10.0.0.1"
    else:
        async_resolver = AsyncFlipResolver(first=["127.0.0.1"], second=["10.0.0.1"])
        resolver = async_resolver
        inner = AsyncRecordingBackend()

        async def _run() -> httpx.Response:
            async with SafeAsyncClient(policy, resolver=async_resolver, limits=limits) as client:
                _attach_inner(client, inner)
                resp1 = await client.get(url)
                with pytest.raises(BlockedAddressError) as exc_info:
                    await client.get(url)
                assert exc_info.value.address == "10.0.0.1"
                return resp1

        r1 = anyio.run(_run, backend=mode)

    assert r1.status_code == 200
    assert resolver.calls == Counter({"rebind.test": 2})
    assert len(inner.dials) == 1
    assert inner.dials[0][0] == "127.0.0.1"


def test_no_second_lookup_exists(
    mode: str,
    http_srv: ServerInfo,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-05 / T7"""

    orig_sync_getaddrinfo = socket.getaddrinfo

    def _forbid_sync(*args: Any, **kwargs: Any) -> Any:
        # stdlib socket.create_connection calls getaddrinfo on the already-resolved IP literal.
        if args and args[0] != "127.0.0.1":
            raise AssertionError(f"unexpected socket.getaddrinfo call: {args[0]!r}")
        return orig_sync_getaddrinfo(*args, **kwargs)

    async def _forbid_async(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("unexpected anyio.getaddrinfo call")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_sync)
    monkeypatch.setattr(anyio, "getaddrinfo", _forbid_async)

    policy = _loopback_policy(http_srv.port)
    resp = run(
        mode,
        policy,
        "GET",
        f"http://pinned.test:{http_srv.port}/ok",
        resolver_table={"pinned.test": ["127.0.0.1"]},
    )
    assert resp.status_code == 200
    assert resp.content == b"ok"


def test_dial_target_is_validated_ip(mode: str, http_srv: ServerInfo) -> None:
    """FR-05 / T7"""
    policy = _loopback_policy(http_srv.port)
    inner = RecordingBackend() if mode == "sync" else AsyncRecordingBackend()
    resp = run(
        mode,
        policy,
        "GET",
        f"http://pinned.test:{http_srv.port}/ok",
        resolver_table={"pinned.test": ["127.0.0.1"]},
        inner=inner,
    )
    assert resp.status_code == 200
    assert len(inner.dials) == 1
    assert inner.dials[0][0] == "127.0.0.1"
    assert inner.dials[0][1] == http_srv.port


def test_split_answer_rejected_wholesale(mode: str) -> None:
    """FR-05 / T8"""
    inner = RecordingBackend() if mode == "sync" else AsyncRecordingBackend()
    resolver = (
        FakeResolver({"split.test": ["93.184.216.34", "10.0.0.1"]})
        if mode == "sync"
        else AsyncFakeResolver({"split.test": ["93.184.216.34", "10.0.0.1"]})
    )
    with pytest.raises(BlockedAddressError) as exc_info:
        run(mode, Policy(), "GET", "http://split.test/", resolver=resolver, inner=inner)
    assert exc_info.value.address == "10.0.0.1"
    assert inner.dials == []
    assert resolver.calls == Counter({"split.test": 1})
