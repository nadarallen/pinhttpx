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
    SafeTransport,
    TotalTimeoutError,
)
from pinhttpx._deadline import Deadline, use_deadline
from tests._fakes import ScriptedBackend, fake_resolver

_OK_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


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
    def __init__(self, response: httpcore.Response | None = None) -> None:
        self.requests: list[httpcore.Request] = []
        self._response = response or httpcore.Response(200, content=b"ok")

    def handle_request(self, request: httpcore.Request) -> httpcore.Response:
        self.requests.append(request)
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
