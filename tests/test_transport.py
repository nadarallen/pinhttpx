from __future__ import annotations

import gc
import time
import warnings
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import anyio
import httpcore
import httpx
import pytest

from pinhttpx import (
    BlockedAddressError,
    BlockedHostError,
    BlockedPortError,
    BlockedRequestError,
    BlockedSchemeError,
    Policy,
    ResponseTooLargeError,
    SafeAsyncTransport,
    SafeTransport,
    TotalTimeoutError,
    UnsupportedContentEncodingError,
)
from pinhttpx._deadline import Deadline, use_deadline
from tests._fakes import (
    AsyncScriptedBackend,
    ScriptedBackend,
    async_fake_resolver,
    fake_resolver,
)
from tests._servers import ServerInfo

_OK_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

# Upstream httpcore PR #1119: aborting an async body between chunks leaves
# httpcore's inner asyncgens unclosed on Trio until GC.
_HTTPCORE_ASYNCGEN_FILTER = (
    r"ignore:Exception ignored (in|while finalizing generator).*"
    r"(PoolByteStream|HTTP11ConnectionByteStream|AsyncHTTP11Connection\._receive_response_body)"
    r".*:pytest.PytestUnraisableExceptionWarning"
)


def _loopback_policy(port: int, **overrides: Any) -> Policy:
    return Policy(
        allow_networks=["127.0.0.0/8"],
        allowed_ports={port},
        **overrides,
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


class _SpyPool:
    def __init__(
        self,
        response: httpcore.Response | None = None,
        error: BaseException | None = None,
    ) -> None:
        self.requests: list[httpcore.Request] = []
        self._response = response or httpcore.Response(200, content=b"ok")
        self._error = error

    def handle_request(self, request: httpcore.Request) -> httpcore.Response:
        self.requests.append(request)
        if self._error is not None:
            raise self._error
        return self._response

    async def handle_async_request(self, request: httpcore.Request) -> httpcore.Response:
        self.requests.append(request)
        if self._error is not None:
            raise self._error
        return self._response

    def close(self) -> None:
        pass

    async def aclose(self) -> None:
        pass


def _make_transport_and_inner(
    mode: str,
    policy: Policy,
    *,
    table: Mapping[str, list[str]] | None = None,
    responses: Mapping[tuple[str, int], bytes] | None = None,
    limits: httpx.Limits | None = None,
) -> tuple[Any, Any]:
    resp_map = dict(responses) if responses is not None else {}
    resolver_table = dict(table) if table is not None else {}
    if mode == "sync":
        inner = ScriptedBackend(resp_map)
        transport = SafeTransport(
            policy,
            limits=limits,
            resolver=fake_resolver(resolver_table),
            network_backend=inner,
        )
        return transport, inner
    async_inner = AsyncScriptedBackend(resp_map)
    async_transport = SafeAsyncTransport(
        policy,
        limits=limits,
        resolver=async_fake_resolver(resolver_table),
        network_backend=async_inner,
    )
    return async_transport, async_inner


def _send_via_transport(
    mode: str,
    transport: SafeTransport | SafeAsyncTransport,
    req: httpx.Request,
) -> httpx.Response:
    if isinstance(transport, SafeTransport):
        with transport:
            resp = transport.handle_request(req)
            resp.read()
            return resp

    async def _run() -> httpx.Response:
        async with transport:
            resp = await transport.handle_async_request(req)
            await resp.aread()
            return resp

    return anyio.run(_run, backend=mode)


def _request_via_client(
    mode: str,
    policy: Policy,
    method: str,
    url: str,
    *,
    limits: httpx.Limits | None = None,
    params: Mapping[str, str] | None = None,
    headers: Mapping[str, str] | None = None,
) -> httpx.Response:
    if mode == "sync":
        with httpx.Client(transport=SafeTransport(policy, limits=limits)) as client:
            return client.request(method, url, params=params, headers=headers)

    async def _run() -> httpx.Response:
        async with httpx.AsyncClient(transport=SafeAsyncTransport(policy, limits=limits)) as client:
            return await client.request(method, url, params=params, headers=headers)

    return anyio.run(_run, backend=mode)


@pytest.mark.parametrize(
    "scheme",
    [
        pytest.param("file", id="file"),
        pytest.param("gopher", id="gopher"),
        pytest.param("ftp", id="ftp"),
        pytest.param("dict", id="dict"),
        pytest.param("ws", id="ws"),
    ],
)
def test_scheme_blocked(mode: str, scheme: str) -> None:
    """FR-08 / T10"""
    transport, inner = _make_transport_and_inner(
        mode,
        Policy(),
        table={"example.test": ["93.184.216.34"]},
        responses={("93.184.216.34", 80): _OK_RESPONSE},
    )
    url = f"{scheme}:///etc/passwd" if scheme == "file" else f"{scheme}://example.test/"
    req = httpx.Request("GET", url)
    with pytest.raises(BlockedSchemeError) as exc_info:
        _send_via_transport(mode, transport, req)
    assert exc_info.value.scheme == scheme
    assert exc_info.value.request is req
    assert inner.dials == []


@pytest.mark.parametrize(
    "port",
    [
        pytest.param(22, id="22"),
        pytest.param(6379, id="6379"),
        pytest.param(8080, id="8080"),
    ],
)
def test_port_blocked(mode: str, port: int) -> None:
    """FR-09 / T10"""
    transport, inner = _make_transport_and_inner(
        mode,
        Policy(),
        table={"example.test": ["93.184.216.34"]},
        responses={("93.184.216.34", port): _OK_RESPONSE},
    )
    req = httpx.Request("GET", f"http://example.test:{port}/")
    with pytest.raises(BlockedPortError) as exc_info:
        _send_via_transport(mode, transport, req)
    assert exc_info.value.port == port
    assert exc_info.value.request is req
    assert inner.dials == []


def test_port_any_when_none(mode: str) -> None:
    """FR-09"""
    transport, inner = _make_transport_and_inner(
        mode,
        Policy(allowed_ports=None),
        table={"example.test": ["93.184.216.34"]},
        responses={("93.184.216.34", 8080): _OK_RESPONSE},
    )
    req = httpx.Request("GET", "http://example.test:8080/")
    resp = _send_via_transport(mode, transport, req)
    assert resp.status_code == 200
    assert resp.content == b"ok"
    assert len(inner.dials) == 1
    assert inner.dials[0][:2] == ("93.184.216.34", 8080)


def test_host_blocked_uses_raw_host(mode: str) -> None:
    """FR-15 / M1 / T11"""
    transport, inner = _make_transport_and_inner(
        mode,
        Policy(blocked_hosts=["*.bücher.example"]),
        table={"www.xn--bcher-kva.example": ["93.184.216.34"]},
        responses={("93.184.216.34", 80): _OK_RESPONSE},
    )
    req = httpx.Request("GET", "http://www.bücher.example/")
    with pytest.raises(BlockedHostError) as exc_info:
        _send_via_transport(mode, transport, req)
    assert exc_info.value.request is req
    assert inner.dials == []


@pytest.mark.parametrize(
    "ext_key",
    [
        pytest.param("sni_hostname", id="sni_hostname"),
        pytest.param("target", id="target"),
    ],
)
def test_unsafe_extensions_refused(mode: str, ext_key: str) -> None:
    """FR-19 / m7 / T17"""
    transport, inner = _make_transport_and_inner(
        mode,
        Policy(),
        table={"example.test": ["93.184.216.34"]},
        responses={("93.184.216.34", 80): _OK_RESPONSE},
    )
    req = httpx.Request("GET", "http://example.test/", extensions={ext_key: b"evil.test"})
    with pytest.raises(BlockedRequestError) as exc_info:
        _send_via_transport(mode, transport, req)
    assert exc_info.value.request is req
    assert inner.dials == []


def test_unsafe_extensions_allowed_when_opted_in(mode: str) -> None:
    """FR-19 / T17"""
    transport, inner = _make_transport_and_inner(
        mode,
        Policy(allow_unsafe_extensions=True),
        table={"example.test": ["93.184.216.34"]},
        responses={("93.184.216.34", 80): _OK_RESPONSE},
    )
    req = httpx.Request("GET", "http://example.test/", extensions={"target": b"/ok"})
    resp = _send_via_transport(mode, transport, req)
    assert resp.status_code == 200
    assert resp.content == b"ok"
    assert len(inner.dials) == 1


def test_timeout_extension_clamped(mode: str, fake_clock: _FakeClock) -> None:
    """FR-17 / M3 / T13"""
    spy = _SpyPool()
    if mode == "sync":
        transport = SafeTransport(Policy(total_timeout=2.0))
        transport._pool = spy  # type: ignore[assignment]
        with httpx.Client(transport=transport, timeout=10.0) as client:
            resp = client.get("http://example.test/")
    else:
        async_transport = SafeAsyncTransport(Policy(total_timeout=2.0))
        async_transport._pool = spy  # type: ignore[assignment]

        async def _run() -> httpx.Response:
            async with httpx.AsyncClient(transport=async_transport, timeout=10.0) as client:
                return await client.get("http://example.test/")

        resp = anyio.run(_run, backend=mode)

    assert resp.status_code == 200
    assert len(spy.requests) == 1
    timeouts = spy.requests[0].extensions.get("timeout")
    assert isinstance(timeouts, Mapping)
    for key in ("connect", "read", "write", "pool"):
        assert timeouts[key] == pytest.approx(2.0)


@pytest.mark.parametrize(
    ("url", "extensions", "policy_kwargs", "expired", "expected_cls"),
    [
        pytest.param("file:///etc/passwd", {}, {}, False, BlockedSchemeError, id="scheme"),
        pytest.param("http://example.test:22/", {}, {}, False, BlockedPortError, id="port"),
        pytest.param(
            "http://metadata.google.internal/",
            {},
            {},
            False,
            BlockedHostError,
            id="host",
        ),
        pytest.param(
            "http://example.test/",
            {"sni_hostname": "evil.test"},
            {},
            False,
            BlockedRequestError,
            id="unsafe-ext",
        ),
        pytest.param("http://127.0.0.1/", {}, {}, False, BlockedAddressError, id="address"),
        pytest.param(
            "http://example.test/",
            {},
            {"total_timeout": 1.0},
            True,
            TotalTimeoutError,
            id="total-timeout",
        ),
    ],
)
def test_errors_carry_request(
    mode: str,
    fake_clock: _FakeClock,
    url: str,
    extensions: dict[str, Any],
    policy_kwargs: dict[str, Any],
    expired: bool,
    expected_cls: type[Exception],
) -> None:
    """ARCHITECTURE 7"""
    transport, inner = _make_transport_and_inner(mode, Policy(**policy_kwargs))
    req = httpx.Request("GET", url, extensions=extensions)
    deadline = Deadline.start(1.0)
    if expired:
        fake_clock.advance(2.0)

    with use_deadline(deadline if expired else None), pytest.raises(expected_cls) as exc_info:
        _send_via_transport(mode, transport, req)
    assert isinstance(exc_info.value, httpx.RequestError)
    assert exc_info.value.request is req
    assert inner.dials == []


def test_content_length_over_cap_rejected(mode: str, http_srv: ServerInfo) -> None:
    """FR-16 / T12"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    with pytest.raises(ResponseTooLargeError) as exc_info:
        _request_via_client(mode, policy, "GET", http_srv.url("/big?n=100000"))
    assert exc_info.value.limit == 1000
    assert exc_info.value.received is None
    assert exc_info.value.request.url.path == "/big"


@pytest.mark.filterwarnings(_HTTPCORE_ASYNCGEN_FILTER)
def test_streamed_over_cap_rejected(mode: str, http_srv: ServerInfo) -> None:
    """FR-16 / T12"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    with pytest.raises(ResponseTooLargeError) as exc_info:
        _request_via_client(mode, policy, "GET", http_srv.url("/stream?n=100000"))
    assert exc_info.value.limit == 1000
    assert exc_info.value.received is not None
    assert exc_info.value.received > 1000
    assert exc_info.value.request.url.path == "/stream"


def test_exactly_at_cap_allowed(mode: str, http_srv: ServerInfo) -> None:
    """FR-16"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    resp = _request_via_client(mode, policy, "GET", http_srv.url("/big?n=1000"))
    assert resp.status_code == 200
    assert len(resp.content) == 1000


def test_no_cap_when_none(mode: str, http_srv: ServerInfo) -> None:
    """FR-16"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=None)
    resp = _request_via_client(mode, policy, "GET", http_srv.url("/big?n=5000"))
    assert resp.status_code == 200
    assert len(resp.content) == 5000


@pytest.mark.parametrize(
    ("method", "path"),
    [
        pytest.param("HEAD", "/ok", id="HEAD"),
        pytest.param("GET", "/status?code=204&cl=999999999", id="204"),
        pytest.param("GET", "/status?code=304&cl=999999999", id="304"),
    ],
)
def test_no_body_responses_ignore_content_length(
    mode: str,
    http_srv: ServerInfo,
    method: str,
    path: str,
) -> None:
    """m1 / FR-16"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    resp = _request_via_client(mode, policy, method, http_srv.url(path))
    assert resp.status_code in {200, 204, 304}


@pytest.mark.parametrize(
    "encoding",
    [
        pytest.param("gzip", id="gzip"),
        pytest.param("GZIP", id="GZIP"),
        pytest.param(" gzip ", id="gzip-padded"),
        pytest.param("x-gzip", id="x-gzip"),
        pytest.param("deflate", id="deflate"),
        pytest.param("br", id="br"),
        pytest.param("zstd", id="zstd"),
        pytest.param("identity, gzip", id="identity-then-gzip"),
        pytest.param("gzip;q=1", id="gzip-params"),
    ],
)
def test_compressed_rejected(mode: str, http_srv: ServerInfo, encoding: str) -> None:
    """FR-18 / T14"""
    policy = _loopback_policy(http_srv.port)
    with pytest.raises(UnsupportedContentEncodingError) as exc_info:
        _request_via_client(
            mode,
            policy,
            "GET",
            http_srv.url("/encoding"),
            params={"value": encoding},
        )
    assert exc_info.value.encoding
    assert exc_info.value.request.url.path == "/encoding"


@pytest.mark.parametrize(
    "encoding",
    [
        pytest.param("identity", id="identity"),
        pytest.param("", id="empty"),
    ],
)
def test_identity_encoding_allowed(mode: str, http_srv: ServerInfo, encoding: str) -> None:
    """FR-18"""
    policy = _loopback_policy(http_srv.port)
    resp = _request_via_client(
        mode,
        policy,
        "GET",
        http_srv.url("/encoding"),
        params={"value": encoding},
    )
    assert resp.status_code == 200
    assert resp.content == b"ok"


def test_compression_allowed_when_disabled(mode: str, http_srv: ServerInfo) -> None:
    """FR-18"""
    policy = _loopback_policy(http_srv.port, reject_content_encoding=False)
    resp = _request_via_client(
        mode,
        policy,
        "GET",
        http_srv.url("/gzip"),
        headers={"Accept-Encoding": "gzip"},
    )
    assert resp.status_code == 200
    assert resp.content == b"ok"


@pytest.mark.filterwarnings(_HTTPCORE_ASYNCGEN_FILTER)
def test_pool_reusable_after_abort(mode: str, http_srv: ServerInfo) -> None:
    """FR-16 / LESSONS"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    limits = httpx.Limits(max_connections=1)

    if mode == "sync":
        with httpx.Client(transport=SafeTransport(policy, limits=limits)) as client:
            for path in ("/big?n=100000", "/stream?n=100000", "/big?n=5000"):
                with pytest.raises(ResponseTooLargeError):
                    client.get(http_srv.url(path))
            resp = client.get(http_srv.url("/ok"))
    else:

        async def _run() -> httpx.Response:
            async with httpx.AsyncClient(
                transport=SafeAsyncTransport(policy, limits=limits)
            ) as client:
                for path in ("/big?n=100000", "/stream?n=100000", "/big?n=5000"):
                    with pytest.raises(ResponseTooLargeError):
                        await client.get(http_srv.url(path))
                gc.collect()
                return await client.get(http_srv.url("/ok"))

        resp = anyio.run(_run, backend=mode)
        gc.collect()

    assert resp.status_code == 200
    assert resp.content == b"ok"


def test_async_body_closes_aiter_stream_on_abort(http_srv: ServerInfo) -> None:
    """m3 / FR-16"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)

    async def _abort(client: httpx.AsyncClient) -> None:
        with pytest.raises(ResponseTooLargeError):
            await client.get(http_srv.url("/stream?n=100000"))

    async def _run() -> None:
        async with httpx.AsyncClient(transport=SafeAsyncTransport(policy)) as client:
            await _abort(client)
            gc.collect()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        anyio.run(_run, backend="trio")
        gc.collect()

    assert not any("Response.aiter_stream" in str(w.message) for w in caught)


@pytest.mark.filterwarnings(_HTTPCORE_ASYNCGEN_FILTER)
def test_streaming_iter_raw_hits_cap(mode: str, http_srv: ServerInfo) -> None:
    """FR-16 / T12"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    if mode == "sync":
        with (
            httpx.Client(transport=SafeTransport(policy)) as client,
            client.stream("GET", http_srv.url("/stream?n=100000")) as resp,
            pytest.raises(ResponseTooLargeError),
        ):
            list(resp.iter_raw())
    else:

        async def _run() -> None:
            async with (
                httpx.AsyncClient(transport=SafeAsyncTransport(policy)) as client,
                client.stream("GET", http_srv.url("/stream?n=100000")) as resp,
            ):
                with pytest.raises(ResponseTooLargeError):
                    _ = [chunk async for chunk in resp.aiter_raw()]

        anyio.run(_run, backend=mode)


@pytest.mark.parametrize(
    ("core_exc", "expected_httpx_exc"),
    [
        pytest.param(httpcore.ConnectTimeout("ct"), httpx.ConnectTimeout, id="ConnectTimeout"),
        pytest.param(httpcore.ReadTimeout("rt"), httpx.ReadTimeout, id="ReadTimeout"),
        pytest.param(httpcore.WriteTimeout("wt"), httpx.WriteTimeout, id="WriteTimeout"),
        pytest.param(httpcore.PoolTimeout("pt"), httpx.PoolTimeout, id="PoolTimeout"),
        pytest.param(
            httpcore.TimeoutException("te"), httpx.TimeoutException, id="TimeoutException"
        ),
        pytest.param(httpcore.ConnectError("ce"), httpx.ConnectError, id="ConnectError"),
        pytest.param(httpcore.ReadError("re"), httpx.ReadError, id="ReadError"),
        pytest.param(httpcore.WriteError("we"), httpx.WriteError, id="WriteError"),
        pytest.param(httpcore.NetworkError("ne"), httpx.NetworkError, id="NetworkError"),
        pytest.param(httpcore.ProxyError("px"), httpx.ProxyError, id="ProxyError"),
        pytest.param(
            httpcore.UnsupportedProtocol("up"),
            httpx.UnsupportedProtocol,
            id="UnsupportedProtocol",
        ),
        pytest.param(
            httpcore.LocalProtocolError("lp"),
            httpx.LocalProtocolError,
            id="LocalProtocolError",
        ),
        pytest.param(
            httpcore.RemoteProtocolError("rp"),
            httpx.RemoteProtocolError,
            id="RemoteProtocolError",
        ),
        pytest.param(httpcore.ProtocolError("pe"), httpx.ProtocolError, id="ProtocolError"),
    ],
)
def test_httpcore_errors_mapped(
    mode: str,
    core_exc: Exception,
    expected_httpx_exc: type[httpx.RequestError],
) -> None:
    """ARCHITECTURE 7"""
    spy = _SpyPool(error=core_exc)
    transport = SafeTransport(Policy()) if mode == "sync" else SafeAsyncTransport(Policy())
    transport._pool = spy  # type: ignore[assignment]
    req = httpx.Request("GET", "http://example.test/")
    with pytest.raises(expected_httpx_exc) as exc_info:
        _send_via_transport(mode, transport, req)
    assert type(exc_info.value) is expected_httpx_exc
    assert exc_info.value.request is req
    assert exc_info.value.__cause__ is core_exc


def test_ssrf_error_passes_through(mode: str) -> None:
    """ARCHITECTURE 7"""
    err = BlockedAddressError("example.test", "127.0.0.1", "loopback")
    spy = _SpyPool(error=err)
    transport = SafeTransport(Policy()) if mode == "sync" else SafeAsyncTransport(Policy())
    transport._pool = spy  # type: ignore[assignment]
    req = httpx.Request("GET", "http://example.test/")
    with pytest.raises(BlockedAddressError) as exc_info:
        _send_via_transport(mode, transport, req)
    assert exc_info.value is err
    assert exc_info.value.request is req


def test_timeout_after_deadline_becomes_total_timeout(
    mode: str,
    fake_clock: _FakeClock,
) -> None:
    """FR-17 / M3 / T13"""

    class _ExpiringTimeoutPool(_SpyPool):
        def handle_request(self, request: httpcore.Request) -> httpcore.Response:
            fake_clock.advance(5.0)
            return super().handle_request(request)

        async def handle_async_request(self, request: httpcore.Request) -> httpcore.Response:
            fake_clock.advance(5.0)
            return await super().handle_async_request(request)

    core_err = httpcore.ReadTimeout("slow read")
    spy = _ExpiringTimeoutPool(error=core_err)
    policy = Policy(total_timeout=3.0)
    transport = SafeTransport(policy) if mode == "sync" else SafeAsyncTransport(policy)
    transport._pool = spy  # type: ignore[assignment]
    req = httpx.Request("GET", "http://example.test/")
    with pytest.raises(TotalTimeoutError) as exc_info:
        _send_via_transport(mode, transport, req)
    assert exc_info.value.timeout == 3.0
    assert exc_info.value.request is req
    assert exc_info.value.__cause__ is core_err


def test_timeout_before_deadline_stays_read_timeout(
    mode: str,
    fake_clock: _FakeClock,
) -> None:
    """ARCHITECTURE 5"""
    core_err = httpcore.ReadTimeout("per-read timeout")
    spy = _SpyPool(error=core_err)
    policy = Policy(total_timeout=10.0)
    transport = SafeTransport(policy) if mode == "sync" else SafeAsyncTransport(policy)
    transport._pool = spy  # type: ignore[assignment]
    req = httpx.Request("GET", "http://example.test/")
    with pytest.raises(httpx.ReadTimeout) as exc_info:
        _send_via_transport(mode, transport, req)
    assert not isinstance(exc_info.value, TotalTimeoutError)
    assert exc_info.value.request is req


def test_total_timeout_catchable_as_httpx_timeout(
    mode: str,
    fake_clock: _FakeClock,
) -> None:
    """ARCHITECTURE 7"""
    transport = (
        SafeTransport(Policy(total_timeout=1.0))
        if mode == "sync"
        else SafeAsyncTransport(Policy(total_timeout=1.0))
    )
    deadline = Deadline.start(1.0)
    fake_clock.advance(2.0)
    req = httpx.Request("GET", "http://example.test/")
    with use_deadline(deadline), pytest.raises(httpx.TimeoutException) as exc_info:
        _send_via_transport(mode, transport, req)
    assert isinstance(exc_info.value, TotalTimeoutError)
    assert exc_info.value.request is req


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_async_fail_after_maps_to_total_timeout(backend: str) -> None:
    """FR-17 / M3"""

    class _SlowAsyncPool(_SpyPool):
        async def handle_async_request(self, request: httpcore.Request) -> httpcore.Response:
            await anyio.sleep(1.0)
            return await super().handle_async_request(request)

    transport = SafeAsyncTransport(Policy(total_timeout=0.05))
    transport._pool = _SlowAsyncPool()  # type: ignore[assignment]
    req = httpx.Request("GET", "http://example.test/")
    with pytest.raises(TotalTimeoutError) as exc_info:
        _send_via_transport(backend, transport, req)
    assert exc_info.value.timeout == 0.05
    assert exc_info.value.request is req


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_async_cancellation_mid_body_leaves_pool_usable(
    backend: str,
    http_srv: ServerInfo,
) -> None:
    """FR-16 / ARCHITECTURE 6"""
    policy = _loopback_policy(http_srv.port)
    limits = httpx.Limits(max_connections=1)

    async def _run() -> httpx.Response:
        async with httpx.AsyncClient(transport=SafeAsyncTransport(policy, limits=limits)) as client:
            with anyio.move_on_after(0.15):
                async with client.stream("GET", http_srv.url("/drip?n=20&every=0.1")) as resp:
                    async for _ in resp.aiter_bytes():
                        pass
            return await client.get(http_srv.url("/ok"))

    resp = anyio.run(_run, backend=backend)
    assert resp.status_code == 200
    assert resp.content == b"ok"


def test_async_gate_pool_timeout_and_release(http_srv: ServerInfo) -> None:
    """F1: gate bounds pool wait and releases on close."""
    policy = _loopback_policy(http_srv.port)
    limits = httpx.Limits(max_connections=1)

    async def _run() -> None:
        async with httpx.AsyncClient(transport=SafeAsyncTransport(policy, limits=limits)) as client:
            req1 = client.build_request("GET", http_srv.url("/ok"))
            resp1 = await client.send(req1, stream=True)
            try:
                with pytest.raises(httpx.PoolTimeout):
                    await client.get(
                        http_srv.url("/ok"),
                        timeout=httpx.Timeout(5.0, pool=0.05),
                    )
            finally:
                await resp1.aclose()

            resp2 = await client.get(http_srv.url("/ok"))
            assert resp2.status_code == 200

    anyio.run(_run, backend="asyncio")


def test_async_gate_double_close_releases_once(http_srv: ServerInfo) -> None:
    """F1: closing a response twice does not release two gate slots."""
    policy = _loopback_policy(http_srv.port)
    limits = httpx.Limits(max_connections=1)

    async def _run() -> None:
        async with httpx.AsyncClient(transport=SafeAsyncTransport(policy, limits=limits)) as client:
            resp1 = await client.send(client.build_request("GET", http_srv.url("/ok")), stream=True)
            await resp1.aclose()
            await resp1.aclose()

            resp2 = await client.send(client.build_request("GET", http_srv.url("/ok")), stream=True)
            try:
                with pytest.raises(httpx.PoolTimeout):
                    await client.get(
                        http_srv.url("/ok"),
                        timeout=httpx.Timeout(5.0, pool=0.05),
                    )
            finally:
                await resp2.aclose()

    anyio.run(_run, backend="asyncio")


def test_async_gate_releases_on_header_error(http_srv: ServerInfo) -> None:
    """F1: response rejected by Content-Length header check releases its gate slot."""
    policy = _loopback_policy(http_srv.port, max_response_bytes=100)
    limits = httpx.Limits(max_connections=1)

    async def _run() -> None:
        async with httpx.AsyncClient(transport=SafeAsyncTransport(policy, limits=limits)) as client:
            with pytest.raises(ResponseTooLargeError):
                await client.get(http_srv.url("/big?n=1000"))
            resp = await client.get(http_srv.url("/ok"))
            assert resp.status_code == 200

    anyio.run(_run, backend="asyncio")


def test_async_gate_pool_zero_uses_free_slot(http_srv: ServerInfo) -> None:
    """F1: pool=0 means do not wait; a free slot is still used."""

    async def _run() -> httpx.Response:
        transport = SafeAsyncTransport(_loopback_policy(http_srv.port))
        async with httpx.AsyncClient(transport=transport) as client:
            return await client.get(http_srv.url("/ok"), timeout=httpx.Timeout(5.0, pool=0))

    assert anyio.run(_run).status_code == 200


def test_async_gate_without_timeout_extension(http_srv: ServerInfo) -> None:
    """F1: a direct call with no timeout extension and no total_timeout works."""

    async def _run() -> int:
        policy = _loopback_policy(http_srv.port, total_timeout=None)
        async with SafeAsyncTransport(policy) as transport:
            resp = await transport.handle_async_request(httpx.Request("GET", http_srv.url("/ok")))
            await resp.aclose()
            return resp.status_code

    assert anyio.run(_run) == 200
