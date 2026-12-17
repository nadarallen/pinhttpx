from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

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
    SafeTransport,
    TotalTimeoutError,
    UnsupportedContentEncodingError,
)
from pinhttpx._deadline import Deadline, use_deadline
from tests._fakes import ScriptedBackend, fake_resolver
from tests._servers import ServerInfo

_OK_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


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

    def close(self) -> None:
        pass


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
def test_scheme_blocked(scheme: str) -> None:
    """FR-08 / T10"""
    inner = ScriptedBackend({("93.184.216.34", 80): _OK_RESPONSE})
    transport = SafeTransport(
        Policy(),
        resolver=fake_resolver({"example.test": ["93.184.216.34"]}),
        network_backend=inner,
    )
    url = f"{scheme}:///etc/passwd" if scheme == "file" else f"{scheme}://example.test/"
    req = httpx.Request("GET", url)
    with transport, pytest.raises(BlockedSchemeError) as exc_info:
        transport.handle_request(req)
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
def test_port_blocked(port: int) -> None:
    """FR-09 / T10"""
    inner = ScriptedBackend({("93.184.216.34", port): _OK_RESPONSE})
    transport = SafeTransport(
        Policy(),
        resolver=fake_resolver({"example.test": ["93.184.216.34"]}),
        network_backend=inner,
    )
    req = httpx.Request("GET", f"http://example.test:{port}/")
    with transport, pytest.raises(BlockedPortError) as exc_info:
        transport.handle_request(req)
    assert exc_info.value.port == port
    assert exc_info.value.request is req
    assert inner.dials == []


def test_port_any_when_none() -> None:
    """FR-09"""
    inner = ScriptedBackend({("93.184.216.34", 8080): _OK_RESPONSE})
    transport = SafeTransport(
        Policy(allowed_ports=None),
        resolver=fake_resolver({"example.test": ["93.184.216.34"]}),
        network_backend=inner,
    )
    req = httpx.Request("GET", "http://example.test:8080/")
    with transport:
        resp = transport.handle_request(req)
        resp.read()
    assert resp.status_code == 200
    assert resp.content == b"ok"
    assert len(inner.dials) == 1
    assert inner.dials[0][:2] == ("93.184.216.34", 8080)


def test_host_blocked_uses_raw_host() -> None:
    """FR-15 / M1 / T11"""
    inner = ScriptedBackend({("93.184.216.34", 80): _OK_RESPONSE})
    transport = SafeTransport(
        Policy(blocked_hosts=["*.bücher.example"]),
        resolver=fake_resolver({"www.xn--bcher-kva.example": ["93.184.216.34"]}),
        network_backend=inner,
    )
    req = httpx.Request("GET", "http://www.bücher.example/")
    with transport, pytest.raises(BlockedHostError) as exc_info:
        transport.handle_request(req)
    assert exc_info.value.request is req
    assert inner.dials == []


@pytest.mark.parametrize(
    "ext_key",
    [
        pytest.param("sni_hostname", id="sni_hostname"),
        pytest.param("target", id="target"),
    ],
)
def test_unsafe_extensions_refused(ext_key: str) -> None:
    """FR-19 / m7 / T17"""
    inner = ScriptedBackend({("93.184.216.34", 80): _OK_RESPONSE})
    transport = SafeTransport(
        Policy(),
        resolver=fake_resolver({"example.test": ["93.184.216.34"]}),
        network_backend=inner,
    )
    req = httpx.Request("GET", "http://example.test/", extensions={ext_key: b"evil.test"})
    with transport, pytest.raises(BlockedRequestError) as exc_info:
        transport.handle_request(req)
    assert exc_info.value.request is req
    assert inner.dials == []


def test_unsafe_extensions_allowed_when_opted_in() -> None:
    """FR-19 / T17"""
    inner = ScriptedBackend({("93.184.216.34", 80): _OK_RESPONSE})
    transport = SafeTransport(
        Policy(allow_unsafe_extensions=True),
        resolver=fake_resolver({"example.test": ["93.184.216.34"]}),
        network_backend=inner,
    )
    req = httpx.Request("GET", "http://example.test/", extensions={"target": b"/ok"})
    with transport:
        resp = transport.handle_request(req)
        resp.read()
    assert resp.status_code == 200
    assert resp.content == b"ok"
    assert len(inner.dials) == 1


def test_timeout_extension_clamped(fake_clock: _FakeClock) -> None:
    """FR-17 / M3 / T13"""
    transport = SafeTransport(Policy(total_timeout=2.0))
    spy = _SpyPool()
    transport._pool = spy  # type: ignore[assignment]

    with httpx.Client(transport=transport, timeout=10.0) as client:
        resp = client.get("http://example.test/")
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
    fake_clock: _FakeClock,
    url: str,
    extensions: dict[str, Any],
    policy_kwargs: dict[str, Any],
    expired: bool,
    expected_cls: type[Exception],
) -> None:
    """ARCHITECTURE 7"""
    inner = ScriptedBackend({})
    transport = SafeTransport(
        Policy(**policy_kwargs),
        resolver=fake_resolver({}),
        network_backend=inner,
    )
    req = httpx.Request("GET", url, extensions=extensions)
    deadline = Deadline.start(1.0)
    if expired:
        fake_clock.advance(2.0)

    with (
        transport,
        use_deadline(deadline if expired else None),
        pytest.raises(expected_cls) as exc_info,
    ):
        transport.handle_request(req)
    assert isinstance(exc_info.value, httpx.RequestError)
    assert exc_info.value.request is req
    assert inner.dials == []


def test_content_length_over_cap_rejected(http_srv: ServerInfo) -> None:
    """FR-16 / T12"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    with (
        httpx.Client(transport=SafeTransport(policy)) as client,
        pytest.raises(ResponseTooLargeError) as exc_info,
    ):
        client.get(http_srv.url("/big?n=100000"))
    assert exc_info.value.limit == 1000
    assert exc_info.value.received is None
    assert exc_info.value.request.url.path == "/big"


def test_streamed_over_cap_rejected(http_srv: ServerInfo) -> None:
    """FR-16 / T12"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    with (
        httpx.Client(transport=SafeTransport(policy)) as client,
        pytest.raises(ResponseTooLargeError) as exc_info,
    ):
        client.get(http_srv.url("/stream?n=100000"))
    assert exc_info.value.limit == 1000
    assert exc_info.value.received is not None
    assert exc_info.value.received > 1000
    assert exc_info.value.request.url.path == "/stream"


def test_exactly_at_cap_allowed(http_srv: ServerInfo) -> None:
    """FR-16"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    with httpx.Client(transport=SafeTransport(policy)) as client:
        resp = client.get(http_srv.url("/big?n=1000"))
    assert resp.status_code == 200
    assert len(resp.content) == 1000


def test_no_cap_when_none(http_srv: ServerInfo) -> None:
    """FR-16"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=None)
    with httpx.Client(transport=SafeTransport(policy)) as client:
        resp = client.get(http_srv.url("/big?n=5000"))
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
    http_srv: ServerInfo,
    method: str,
    path: str,
) -> None:
    """m1 / FR-16"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    with httpx.Client(transport=SafeTransport(policy)) as client:
        resp = client.request(method, http_srv.url(path))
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
def test_compressed_rejected(http_srv: ServerInfo, encoding: str) -> None:
    """FR-18 / T14"""
    policy = _loopback_policy(http_srv.port)
    with (
        httpx.Client(transport=SafeTransport(policy)) as client,
        pytest.raises(UnsupportedContentEncodingError) as exc_info,
    ):
        client.get(http_srv.url("/encoding"), params={"value": encoding})
    assert exc_info.value.encoding
    assert exc_info.value.request.url.path == "/encoding"


@pytest.mark.parametrize(
    "encoding",
    [
        pytest.param("identity", id="identity"),
        pytest.param("", id="empty"),
    ],
)
def test_identity_encoding_allowed(http_srv: ServerInfo, encoding: str) -> None:
    """FR-18"""
    policy = _loopback_policy(http_srv.port)
    with httpx.Client(transport=SafeTransport(policy)) as client:
        resp = client.get(http_srv.url("/encoding"), params={"value": encoding})
    assert resp.status_code == 200
    assert resp.content == b"ok"


def test_compression_allowed_when_disabled(http_srv: ServerInfo) -> None:
    """FR-18"""
    policy = _loopback_policy(http_srv.port, reject_content_encoding=False)
    with httpx.Client(transport=SafeTransport(policy)) as client:
        resp = client.get(http_srv.url("/gzip"), headers={"Accept-Encoding": "gzip"})
    assert resp.status_code == 200
    assert resp.content == b"ok"


def test_pool_reusable_after_abort(http_srv: ServerInfo) -> None:
    """FR-16 / LESSONS"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    transport = SafeTransport(policy, limits=httpx.Limits(max_connections=1))
    with httpx.Client(transport=transport) as client:
        for path in ("/big?n=100000", "/stream?n=100000", "/big?n=5000"):
            with pytest.raises(ResponseTooLargeError):
                client.get(http_srv.url(path))
        resp = client.get(http_srv.url("/ok"))
    assert resp.status_code == 200
    assert resp.content == b"ok"


def test_streaming_iter_raw_hits_cap(http_srv: ServerInfo) -> None:
    """FR-16 / T12"""
    policy = _loopback_policy(http_srv.port, max_response_bytes=1000)
    with (
        httpx.Client(transport=SafeTransport(policy)) as client,
        client.stream("GET", http_srv.url("/stream?n=100000")) as resp,
        pytest.raises(ResponseTooLargeError),
    ):
        list(resp.iter_raw())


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
    core_exc: Exception,
    expected_httpx_exc: type[httpx.RequestError],
) -> None:
    """ARCHITECTURE 7"""
    transport = SafeTransport(Policy())
    transport._pool = _SpyPool(error=core_exc)  # type: ignore[assignment]
    req = httpx.Request("GET", "http://example.test/")
    with transport, pytest.raises(expected_httpx_exc) as exc_info:
        transport.handle_request(req)
    assert type(exc_info.value) is expected_httpx_exc
    assert exc_info.value.request is req
    assert exc_info.value.__cause__ is core_exc


def test_ssrf_error_passes_through() -> None:
    """ARCHITECTURE 7"""
    err = BlockedAddressError("example.test", "127.0.0.1", "loopback")
    transport = SafeTransport(Policy())
    transport._pool = _SpyPool(error=err)  # type: ignore[assignment]
    req = httpx.Request("GET", "http://example.test/")
    with transport, pytest.raises(BlockedAddressError) as exc_info:
        transport.handle_request(req)
    assert exc_info.value is err
    assert exc_info.value.request is req


def test_timeout_after_deadline_becomes_total_timeout(fake_clock: _FakeClock) -> None:
    """FR-17 / M3 / T13"""

    class _ExpiringTimeoutPool(_SpyPool):
        def handle_request(self, request: httpcore.Request) -> httpcore.Response:
            fake_clock.advance(5.0)
            return super().handle_request(request)

    core_err = httpcore.ReadTimeout("slow read")
    transport = SafeTransport(Policy(total_timeout=3.0))
    transport._pool = _ExpiringTimeoutPool(error=core_err)  # type: ignore[assignment]
    req = httpx.Request("GET", "http://example.test/")
    with transport, pytest.raises(TotalTimeoutError) as exc_info:
        transport.handle_request(req)
    assert exc_info.value.timeout == 3.0
    assert exc_info.value.request is req
    assert exc_info.value.__cause__ is core_err


def test_timeout_before_deadline_stays_read_timeout(fake_clock: _FakeClock) -> None:
    """ARCHITECTURE 5"""
    core_err = httpcore.ReadTimeout("per-read timeout")
    transport = SafeTransport(Policy(total_timeout=10.0))
    transport._pool = _SpyPool(error=core_err)  # type: ignore[assignment]
    req = httpx.Request("GET", "http://example.test/")
    with transport, pytest.raises(httpx.ReadTimeout) as exc_info:
        transport.handle_request(req)
    assert not isinstance(exc_info.value, TotalTimeoutError)
    assert exc_info.value.request is req


def test_total_timeout_catchable_as_httpx_timeout(fake_clock: _FakeClock) -> None:
    """ARCHITECTURE 7"""
    transport = SafeTransport(Policy(total_timeout=1.0))
    deadline = Deadline.start(1.0)
    fake_clock.advance(2.0)
    req = httpx.Request("GET", "http://example.test/")
    with transport, use_deadline(deadline), pytest.raises(httpx.TimeoutException) as exc_info:
        transport.handle_request(req)
    assert isinstance(exc_info.value, TotalTimeoutError)
    assert exc_info.value.request is req
