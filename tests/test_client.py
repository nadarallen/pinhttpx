from __future__ import annotations

import ssl
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import anyio
import httpx
import pytest
import trustme

from pinhttpx import (
    Policy,
    SafeAsyncClient,
    SafeAsyncTransport,
    SafeClient,
    SafeTransport,
    TotalTimeoutError,
    safe_client_kwargs,
)
from pinhttpx._deadline import DEADLINE_EXTENSION, Deadline
from tests._fakes import AsyncScriptedBackend, ScriptedBackend
from tests._servers import ServerInfo, http_server, tls_server
from tests.conftest import run

_CLIENT_CLASSES: tuple[type[SafeClient | SafeAsyncClient], ...] = (
    SafeClient,
    SafeAsyncClient,
)


@dataclass
class _FakeClock:
    now: float = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def fake_clock(monkeypatch: pytest.MonkeyPatch) -> _FakeClock:
    clock = _FakeClock()
    monkeypatch.setattr(time, "monotonic", clock)
    return clock


def _loopback_policy(port: int, **overrides: Any) -> Policy:
    return Policy(
        allow_networks=["127.0.0.0/8"],
        allowed_ports={port},
        **overrides,
    )


def _close_client(client: SafeClient | SafeAsyncClient) -> None:
    if isinstance(client, SafeClient):
        client.close()
    else:
        anyio.run(client.aclose, backend="asyncio")


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
@pytest.mark.parametrize(
    "kwarg",
    [
        pytest.param("transport", id="transport"),
        pytest.param("mounts", id="mounts"),
        pytest.param("proxy", id="proxy"),
        pytest.param("proxies", id="proxies"),
        pytest.param("app", id="app"),
        pytest.param("cert", id="cert"),
    ],
)
def test_forbidden_kwargs_refused(
    client_cls: type[SafeClient | SafeAsyncClient],
    kwarg: str,
) -> None:
    """FR-14"""
    kwargs: dict[str, Any] = {kwarg: object()}
    with pytest.raises(TypeError, match=kwarg):
        client_cls(**kwargs)


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
def test_http1_false_refused(client_cls: type[SafeClient | SafeAsyncClient]) -> None:
    """FR-14 / ARCHITECTURE 3.5"""
    with pytest.raises(TypeError, match="http1"):
        client_cls(http1=False)


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
def test_http1_true_accepted(client_cls: type[SafeClient | SafeAsyncClient]) -> None:
    """FR-14 / ARCHITECTURE 3.5"""
    client = client_cls(http1=True)
    try:
        assert client.trust_env is False
    finally:
        _close_client(client)


@pytest.mark.parametrize(
    "kwargs",
    [
        pytest.param({"cert": "x.pem"}, id="cert"),
        pytest.param({"http1": False}, id="http1_false"),
    ],
)
def test_safe_client_kwargs_refuses_ignored_kwargs(kwargs: dict[str, Any]) -> None:
    """FR-14 / ARCHITECTURE 3.5"""
    key = next(iter(kwargs))
    with pytest.raises(TypeError, match=key):
        safe_client_kwargs(Policy(), **kwargs)


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
def test_http2_true_refused(client_cls: type[SafeClient | SafeAsyncClient]) -> None:
    """FR-14"""
    with pytest.raises(TypeError, match="http2"):
        client_cls(http2=True)


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
def test_http2_false_accepted(client_cls: type[SafeClient | SafeAsyncClient]) -> None:
    """FR-14 / ARCHITECTURE 3.5"""
    client = client_cls(http2=False)
    try:
        assert client.trust_env is False
    finally:
        _close_client(client)


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
def test_trust_env_true_is_refused(client_cls: type[SafeClient | SafeAsyncClient]) -> None:
    """FR-14 / m5"""
    with pytest.raises(TypeError, match="trust_env"):
        client_cls(trust_env=True)


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
def test_trust_env_false_is_accepted(client_cls: type[SafeClient | SafeAsyncClient]) -> None:
    """FR-14 / m5"""
    client = client_cls(trust_env=False)
    try:
        assert client.trust_env is False
    finally:
        _close_client(client)


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
def test_defaults_applied(client_cls: type[SafeClient | SafeAsyncClient]) -> None:
    """FR-10 / ARCHITECTURE 3.5"""
    policy = Policy(max_redirects=3)
    client = client_cls(policy)
    try:
        assert client.follow_redirects is False
        assert client.max_redirects == 3
        assert client.trust_env is False
        assert client.timeout == httpx.Timeout(10.0)
        assert client.headers["Accept-Encoding"] == "identity"
    finally:
        _close_client(client)


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
def test_explicit_accept_encoding_kept(client_cls: type[SafeClient | SafeAsyncClient]) -> None:
    """ARCHITECTURE 3.5"""
    client = client_cls(headers={"Accept-Encoding": "gzip"})
    try:
        assert client.headers["Accept-Encoding"] == "gzip"
    finally:
        _close_client(client)


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
def test_no_accept_encoding_override_when_rejection_disabled(
    client_cls: type[SafeClient | SafeAsyncClient],
) -> None:
    """FR-10 / ARCHITECTURE 3.5"""
    policy = Policy(reject_content_encoding=False)
    client = client_cls(policy)
    try:
        assert client.headers["Accept-Encoding"] != "identity"
        assert "gzip" in client.headers["Accept-Encoding"]
    finally:
        _close_client(client)


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
def test_headers_assignment_keeps_accept_encoding_identity(
    client_cls: type[SafeClient | SafeAsyncClient],
) -> None:
    """FR-10 / research F7 recommendation 3"""
    client = client_cls()
    try:
        client.headers = {"X-Custom": "1"}
        assert client.headers["Accept-Encoding"] == "identity"
        assert client.headers["X-Custom"] == "1"

        client.headers = {"Accept-Encoding": "gzip"}
        assert client.headers["Accept-Encoding"] == "gzip"
    finally:
        _close_client(client)

    permissive = client_cls(Policy(reject_content_encoding=False))
    try:
        permissive.headers = {"X-Custom": "1"}
        assert permissive.headers["Accept-Encoding"] != "identity"
    finally:
        _close_client(permissive)


def test_headers_assignment_survives_gzip_capable_server(
    mode: str,
    http_srv: ServerInfo,
) -> None:
    """FR-10 / research F7 recommendation 3"""
    policy = _loopback_policy(http_srv.port)
    if mode == "sync":
        with SafeClient(policy) as client:
            client.headers = {"X-Custom": "1"}
            resp = client.get(http_srv.url("/gzip"))
    else:

        async def _run() -> httpx.Response:
            async with SafeAsyncClient(policy) as client:
                client.headers = {"X-Custom": "1"}
                return await client.get(http_srv.url("/gzip"))

        resp = anyio.run(_run, backend=mode)

    assert resp.status_code == 200
    assert resp.content == b"ok"


@pytest.fixture(scope="module")
def proxy_srv() -> Iterator[ServerInfo]:
    with http_server() as info:
        yield info


@pytest.mark.parametrize("env_var", ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"])
def test_env_proxies_ignored(
    mode: str,
    monkeypatch: pytest.MonkeyPatch,
    http_srv: ServerInfo,
    proxy_srv: ServerInfo,
    ca: trustme.CA,
    env_var: str,
) -> None:
    """FR-14 / T7 / T15"""
    proxy_srv.requests.clear()
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.setenv(env_var, proxy_srv.url("/"))

    if env_var == "HTTPS_PROXY":
        with tls_server(ca, "pinned.test") as tls_srv:
            ctx = ssl.create_default_context()
            ca.configure_trust(ctx)
            policy = Policy(
                allow_networks=["127.0.0.0/8"],
                allowed_ports={tls_srv.port, proxy_srv.port},
            )
            resp = run(
                mode,
                policy,
                "GET",
                f"https://pinned.test:{tls_srv.port}/ok",
                resolver_table={"pinned.test": ["127.0.0.1"]},
                verify=ctx,
            )
    else:
        policy = Policy(
            allow_networks=["127.0.0.0/8"],
            allowed_ports={http_srv.port, proxy_srv.port},
        )
        resp = run(mode, policy, "GET", http_srv.url("/ok"))

    assert resp.status_code == 200
    assert resp.content == b"ok"
    assert proxy_srv.requests == []


@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES, ids=["sync", "async"])
def test_verify_and_limits_honoured(client_cls: type[SafeClient | SafeAsyncClient]) -> None:
    """ARCHITECTURE 3.5"""
    limits = httpx.Limits(
        max_connections=7,
        max_keepalive_connections=3,
        keepalive_expiry=12.0,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client = client_cls(verify=ctx, limits=limits)
    try:
        transport = client._transport
        assert isinstance(transport, (SafeTransport, SafeAsyncTransport))
        pool = transport._pool
        assert pool._max_connections == 7
        assert pool._max_keepalive_connections == 3
        assert pool._keepalive_expiry == 12.0
        assert pool._ssl_context is ctx
    finally:
        _close_client(client)


def test_safe_client_kwargs_contents() -> None:
    """FR-20 / m2"""
    enforcing = Policy(max_redirects=3, reject_content_encoding=True)
    assert safe_client_kwargs(enforcing) == {
        "headers": {"Accept-Encoding": "identity"},
        "max_redirects": 3,
        "trust_env": False,
        "follow_redirects": False,
    }

    permissive = Policy(max_redirects=2, reject_content_encoding=False)
    assert safe_client_kwargs(permissive) == {
        "headers": {},
        "max_redirects": 2,
        "trust_env": False,
        "follow_redirects": False,
    }


def test_plain_client_with_safe_kwargs_works_against_gzip_capable_server(
    mode: str,
    http_srv: ServerInfo,
) -> None:
    """FR-20 / m2"""
    policy = _loopback_policy(http_srv.port)
    kwargs = safe_client_kwargs(policy)
    if mode == "sync":
        with httpx.Client(transport=SafeTransport(policy), **kwargs) as client:
            resp = client.get(http_srv.url("/gzip"))
    else:

        async def _run() -> httpx.Response:
            async with httpx.AsyncClient(
                transport=SafeAsyncTransport(policy),
                **kwargs,
            ) as client:
                return await client.get(http_srv.url("/gzip"))

        resp = anyio.run(_run, backend=mode)

    assert resp.status_code == 200
    assert resp.content == b"ok"


def test_plain_client_redirect_chain_shares_deadline(
    mode: str,
    http_srv: ServerInfo,
    fake_clock: _FakeClock,
) -> None:
    """FR-17 / ARCHITECTURE 5"""
    policy = _loopback_policy(http_srv.port, total_timeout=5.0)
    seen_deadlines: list[Deadline] = []

    class _ClockAdvancingTransport(httpx.BaseTransport):
        def __init__(self, inner: SafeTransport) -> None:
            self._inner = inner

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            resp = self._inner.handle_request(request)
            deadline = request.extensions[DEADLINE_EXTENSION]
            assert isinstance(deadline, Deadline)
            seen_deadlines.append(deadline)
            fake_clock.advance(2.0)
            return resp

        def close(self) -> None:
            self._inner.close()

    class _AsyncClockAdvancingTransport(httpx.AsyncBaseTransport):
        def __init__(self, inner: SafeAsyncTransport) -> None:
            self._inner = inner

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            resp = await self._inner.handle_async_request(request)
            deadline = request.extensions[DEADLINE_EXTENSION]
            assert isinstance(deadline, Deadline)
            seen_deadlines.append(deadline)
            fake_clock.advance(2.0)
            return resp

        async def aclose(self) -> None:
            await self._inner.aclose()

    url = http_srv.url("/redirect?to=/ok")
    if mode == "sync":
        with httpx.Client(
            transport=_ClockAdvancingTransport(SafeTransport(policy)),
            follow_redirects=True,
        ) as client:
            resp = client.get(url)
    else:

        async def _run() -> httpx.Response:
            async with httpx.AsyncClient(
                transport=_AsyncClockAdvancingTransport(SafeAsyncTransport(policy)),
                follow_redirects=True,
            ) as client:
                return await client.get(url)

        resp = anyio.run(_run, backend=mode)

    assert resp.status_code == 200
    assert len(seen_deadlines) == 2
    assert seen_deadlines[0] is seen_deadlines[1]

    # Advancing past total_timeout on the first hop expires the shared deadline before hop 2.
    seen_deadlines.clear()
    slow_policy = _loopback_policy(http_srv.port, total_timeout=1.5)
    if mode == "sync":
        with (
            httpx.Client(
                transport=_ClockAdvancingTransport(SafeTransport(slow_policy)),
                follow_redirects=True,
            ) as client,
            pytest.raises(TotalTimeoutError),
        ):
            client.get(url)
    else:

        async def _run_expired() -> None:
            async with httpx.AsyncClient(
                transport=_AsyncClockAdvancingTransport(SafeAsyncTransport(slow_policy)),
                follow_redirects=True,
            ) as client:
                await client.get(url)

        with pytest.raises(TotalTimeoutError):
            anyio.run(_run_expired, backend=mode)

    assert len(seen_deadlines) == 1


def test_each_send_gets_fresh_deadline(
    mode: str,
    http_srv: ServerInfo,
    fake_clock: _FakeClock,
) -> None:
    """FR-17 / ARCHITECTURE 5"""
    policy = _loopback_policy(http_srv.port, total_timeout=5.0)
    url = http_srv.url("/ok")
    recorded: list[float | None] = []

    if mode == "sync":
        with SafeClient(policy) as client:
            for _ in range(2):
                req = client.build_request("GET", url)
                resp = client.send(req, stream=True)
                try:
                    resp.read()
                finally:
                    resp.close()
                deadline = req.extensions[DEADLINE_EXTENSION]
                assert isinstance(deadline, Deadline)
                recorded.append(deadline.expires_at)
                assert resp.status_code == 200
                fake_clock.advance(10.0)
    else:

        async def _run() -> None:
            async with SafeAsyncClient(policy) as client:
                for _ in range(2):
                    req = client.build_request("GET", url)
                    resp = await client.send(req, stream=True)
                    try:
                        await resp.aread()
                    finally:
                        await resp.aclose()
                    deadline = req.extensions[DEADLINE_EXTENSION]
                    assert isinstance(deadline, Deadline)
                    recorded.append(deadline.expires_at)
                    assert resp.status_code == 200
                    fake_clock.advance(10.0)

        anyio.run(_run, backend=mode)

    assert recorded == [1005.0, 1015.0]


@pytest.mark.parametrize("stream", [False, True])
def test_reused_request_gets_fresh_deadline(
    mode: str,
    http_srv: ServerInfo,
    fake_clock: _FakeClock,
    stream: bool,
) -> None:
    """FR-17: the same Request object sent twice gets the full budget each time."""
    policy = _loopback_policy(http_srv.port, total_timeout=5.0)
    url = http_srv.url("/ok")

    if mode == "sync":
        with SafeClient(policy) as client:
            req = client.build_request("GET", url)
            for _ in range(2):
                resp = client.send(req, stream=stream)
                try:
                    resp.read()
                finally:
                    resp.close()
                assert resp.status_code == 200
                fake_clock.advance(10.0)
    else:

        async def _run() -> None:
            async with SafeAsyncClient(policy) as client:
                req = client.build_request("GET", url)
                for _ in range(2):
                    resp = await client.send(req, stream=stream)
                    try:
                        await resp.aread()
                    finally:
                        await resp.aclose()
                    assert resp.status_code == 200
                    fake_clock.advance(10.0)

        anyio.run(_run, backend=mode)


def test_run_helper_supports_resolver_table_and_inner(mode: str) -> None:
    """FR-05 / FR-11"""
    raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    inner = (
        ScriptedBackend({("93.184.216.34", 80): raw})
        if mode == "sync"
        else AsyncScriptedBackend({("93.184.216.34", 80): raw})
    )
    resp = run(
        mode,
        Policy(),
        "GET",
        "http://example.test/ok",
        resolver_table={"example.test": ["93.184.216.34"]},
        inner=inner,
    )
    assert resp.status_code == 200
    assert resp.content == b"ok"
    assert len(inner.dials) == 1
    assert inner.dials[0][0] == "93.184.216.34"
