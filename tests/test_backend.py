from __future__ import annotations

import ssl
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import anyio
import httpcore
import pytest

from pinhttpx import (
    BlockedAddressError,
    BlockedHostError,
    BlockedRequestError,
    Policy,
    SafeAsyncNetworkBackend,
    SafeNetworkBackend,
    TotalTimeoutError,
)
from pinhttpx._backend import AsyncDeadlineStream, DeadlineStream, validate_addresses
from pinhttpx._deadline import Deadline, use_deadline
from tests._fakes import (
    AsyncRecordingBackend,
    AsyncScriptedBackend,
    RecordingBackend,
    ScriptedBackend,
    async_fake_resolver,
    fake_resolver,
)
from tests._servers import ServerInfo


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


class _RecordingStream(httpcore.NetworkStream):
    def __init__(self) -> None:
        self.read_timeouts: list[float | None] = []
        self.write_timeouts: list[float | None] = []
        self.tls_calls: list[tuple[str | None, float | None]] = []
        self.closed = False
        self.extra: dict[str, Any] = {"socket": "sync-sock"}

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        self.read_timeouts.append(timeout)
        return b"ok"

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.write_timeouts.append(timeout)

    def close(self) -> None:
        self.closed = True

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        self.tls_calls.append((server_hostname, timeout))
        return self

    def get_extra_info(self, info: str) -> Any:
        return self.extra.get(info)


class _AsyncRecordingStream(httpcore.AsyncNetworkStream):
    def __init__(self) -> None:
        self.read_timeouts: list[float | None] = []
        self.write_timeouts: list[float | None] = []
        self.tls_calls: list[tuple[str | None, float | None]] = []
        self.closed = False
        self.extra: dict[str, Any] = {"socket": "async-sock"}

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        self.read_timeouts.append(timeout)
        return b"ok"

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.write_timeouts.append(timeout)

    async def aclose(self) -> None:
        self.closed = True

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self.tls_calls.append((server_hostname, timeout))
        return self

    def get_extra_info(self, info: str) -> Any:
        return self.extra.get(info)


def test_validate_all_public_ok() -> None:
    """FR-05"""
    result = validate_addresses(
        "example.test",
        ["93.184.216.34", "2606:2800:220:1::"],
        Policy(),
    )
    assert result == ["93.184.216.34", "2606:2800:220:1::"]


def test_validate_rejects_mixed_answer() -> None:
    """FR-05 / T8"""
    with pytest.raises(BlockedAddressError) as exc_info:
        validate_addresses(
            "mixed.test",
            ["93.184.216.34", "10.0.0.1"],
            Policy(),
        )
    assert exc_info.value.address == "10.0.0.1"
    assert exc_info.value.host == "mixed.test"


def test_validate_rejects_mapped_private() -> None:
    """FR-02 / FR-05"""
    with pytest.raises(BlockedAddressError):
        validate_addresses("mapped.test", ["::ffff:127.0.0.1"], Policy())


def test_validate_dedupes_preserving_order() -> None:
    """FR-05"""
    result = validate_addresses(
        "dup.test",
        [
            "93.184.216.34",
            "2606:2800:220:1::",
            "93.184.216.34",
            "::ffff:93.184.216.34",
        ],
        Policy(),
    )
    assert result == ["93.184.216.34", "2606:2800:220:1::"]


def test_validate_unparseable() -> None:
    """FR-05"""
    with pytest.raises(BlockedAddressError) as exc_info:
        validate_addresses("bad.test", ["not-an-ip"], Policy())
    assert exc_info.value.reason == "unparseable address"
    assert exc_info.value.address == "not-an-ip"


def test_validate_empty_is_connect_error() -> None:
    """FR-05"""
    with pytest.raises(httpcore.ConnectError, match="no addresses"):
        validate_addresses("empty.test", [], Policy())


def test_validate_unwraps_mapped_public() -> None:
    """FR-02 / FR-05"""
    result = validate_addresses("mapped-pub.test", ["::ffff:8.8.8.8"], Policy())
    assert result == ["8.8.8.8"]


def test_read_clamps_timeout_to_deadline(fake_clock: _FakeClock) -> None:
    """FR-17 / M3"""
    inner = _RecordingStream()
    stream = DeadlineStream(inner)
    deadline = Deadline.start(5.0)
    fake_clock.advance(4.0)
    with use_deadline(deadline):
        data = stream.read(1024, timeout=10.0)
    assert data == b"ok"
    assert inner.read_timeouts == [1.0]


def test_read_without_deadline_passes_timeout_unchanged() -> None:
    """FR-17"""
    inner = _RecordingStream()
    stream = DeadlineStream(inner)
    assert stream.read(1024, timeout=7.5) == b"ok"
    assert stream.read(1024, timeout=None) == b"ok"
    assert inner.read_timeouts == [7.5, None]


def test_read_after_expiry_raises_total_timeout(fake_clock: _FakeClock) -> None:
    """FR-17 / M3"""
    inner = _RecordingStream()
    stream = DeadlineStream(inner)
    deadline = Deadline.start(2.0)
    fake_clock.advance(2.0)
    with use_deadline(deadline), pytest.raises(TotalTimeoutError) as exc_info:
        stream.read(1024, timeout=5.0)
    assert exc_info.value.timeout == 2.0
    assert inner.read_timeouts == []


def test_write_after_expiry_raises_total_timeout(fake_clock: _FakeClock) -> None:
    """FR-17 / M3"""
    inner = _RecordingStream()
    stream = DeadlineStream(inner)
    deadline = Deadline.start(2.0)
    fake_clock.advance(2.0)
    with use_deadline(deadline), pytest.raises(TotalTimeoutError) as exc_info:
        stream.write(b"late", timeout=5.0)
    assert exc_info.value.timeout == 2.0
    assert inner.write_timeouts == []


def test_start_tls_after_expiry_closes_inner_stream(mode: str, fake_clock: _FakeClock) -> None:
    """FR-17 / M3"""
    ctx = ssl.create_default_context()
    deadline = Deadline.start(2.0)
    fake_clock.advance(2.0)

    if mode == "sync":
        inner = _RecordingStream()
        stream = DeadlineStream(inner)
        with use_deadline(deadline), pytest.raises(TotalTimeoutError) as exc_info:
            stream.start_tls(ctx, server_hostname="example.test", timeout=5.0)
        assert exc_info.value.timeout == 2.0
        assert inner.tls_calls == []
        assert inner.closed is True
    else:
        async_inner = _AsyncRecordingStream()
        async_stream = AsyncDeadlineStream(async_inner)

        async def _run() -> None:
            with use_deadline(deadline), pytest.raises(TotalTimeoutError) as exc_info:
                await async_stream.start_tls(ctx, server_hostname="example.test", timeout=5.0)
            assert exc_info.value.timeout == 2.0

        anyio.run(_run, backend=mode)
        assert async_inner.tls_calls == []
        assert async_inner.closed is True


def test_start_tls_error_passes_through(mode: str) -> None:
    """FR-17"""
    ctx = ssl.create_default_context()

    class _FailingTLSStream(_RecordingStream):
        def start_tls(
            self,
            ssl_context: ssl.SSLContext,
            server_hostname: str | None = None,
            timeout: float | None = None,
        ) -> httpcore.NetworkStream:
            raise httpcore.ConnectError("tls boom")

    class _AsyncFailingTLSStream(_AsyncRecordingStream):
        async def start_tls(
            self,
            ssl_context: ssl.SSLContext,
            server_hostname: str | None = None,
            timeout: float | None = None,
        ) -> httpcore.AsyncNetworkStream:
            raise httpcore.ConnectError("tls boom")

    if mode == "sync":
        inner = _FailingTLSStream()
        with pytest.raises(httpcore.ConnectError, match="tls boom"):
            DeadlineStream(inner).start_tls(ctx, server_hostname="example.test")
        assert inner.closed is True
    else:
        async_inner = _AsyncFailingTLSStream()

        async def _run() -> None:
            with pytest.raises(httpcore.ConnectError, match="tls boom"):
                await AsyncDeadlineStream(async_inner).start_tls(
                    ctx, server_hostname="example.test"
                )

        anyio.run(_run, backend=mode)
        assert async_inner.closed is True


def test_write_clamps_timeout(fake_clock: _FakeClock) -> None:
    """FR-17 / M3"""
    inner = _RecordingStream()
    stream = DeadlineStream(inner)
    deadline = Deadline.start(4.0)
    fake_clock.advance(2.5)
    with use_deadline(deadline):
        stream.write(b"hello", timeout=10.0)
    assert inner.write_timeouts == [1.5]


def test_start_tls_returns_wrapped_stream(fake_clock: _FakeClock) -> None:
    """FR-17 / M3"""
    inner = _RecordingStream()
    stream = DeadlineStream(inner)
    ctx = ssl.create_default_context()
    deadline = Deadline.start(5.0)
    fake_clock.advance(3.0)
    with use_deadline(deadline):
        tls_stream = stream.start_tls(ctx, server_hostname="example.test", timeout=10.0)
        assert isinstance(tls_stream, DeadlineStream)
        fake_clock.advance(1.0)
        tls_stream.read(64, timeout=10.0)
    assert inner.tls_calls == [("example.test", 2.0)]
    assert inner.read_timeouts == [1.0]


def test_get_extra_info_passthrough() -> None:
    """FR-17"""
    inner = _RecordingStream()
    stream = DeadlineStream(inner)
    assert stream.get_extra_info("socket") == "sync-sock"
    assert stream.get_extra_info("missing") is None
    stream.close()
    assert inner.closed is True


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_async_stream_clamps(fake_clock: _FakeClock, backend: str) -> None:
    """FR-11 / FR-17 / M3"""

    async def _run() -> None:
        inner = _AsyncRecordingStream()
        stream = AsyncDeadlineStream(inner)
        ctx = ssl.create_default_context()
        deadline = Deadline.start(6.0)
        fake_clock.advance(4.0)

        with use_deadline(deadline):
            assert await stream.read(16, timeout=10.0) == b"ok"
            await stream.write(b"hi", timeout=10.0)
            tls_stream = await stream.start_tls(ctx, server_hostname="example.test", timeout=10.0)
            assert isinstance(tls_stream, AsyncDeadlineStream)
            fake_clock.advance(1.0)
            assert await tls_stream.read(16, timeout=10.0) == b"ok"

        assert inner.read_timeouts == [2.0, 1.0]
        assert inner.write_timeouts == [2.0]
        assert inner.tls_calls == [("example.test", 2.0)]
        assert stream.get_extra_info("socket") == "async-sock"

        fake_clock.advance(1.0)
        with use_deadline(deadline), pytest.raises(TotalTimeoutError):
            await stream.write(b"late", timeout=5.0)
        assert len(inner.write_timeouts) == 1

        await stream.aclose()
        assert inner.closed is True

    anyio.run(_run, backend=backend)


_OK_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


class _ScriptedFailingBackend(httpcore.NetworkBackend):
    def __init__(self, handler: Callable[[str, int, float | None], httpcore.NetworkStream]) -> None:
        self._handler = handler
        self.dials: list[tuple[str, int, float | None]] = []

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        self.dials.append((host, port, timeout))
        return self._handler(host, port, timeout)

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        raise AssertionError("unexpected connect_unix_socket")

    def sleep(self, seconds: float) -> None:
        self.dials.append(("__sleep__", int(seconds), seconds))


class _AsyncScriptedFailingBackend(httpcore.AsyncNetworkBackend):
    def __init__(
        self,
        handler: Callable[[str, int, float | None], httpcore.AsyncNetworkStream],
    ) -> None:
        self._handler = handler
        self.dials: list[tuple[str, int, float | None]] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self.dials.append((host, port, timeout))
        return self._handler(host, port, timeout)

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise AssertionError("unexpected connect_unix_socket")

    async def sleep(self, seconds: float) -> None:
        self.dials.append(("__sleep__", int(seconds), seconds))


def _run_mode(
    mode: str,
    sync_fn: Callable[[], Any],
    async_fn: Callable[[], Awaitable[Any]],
) -> Any:
    if mode == "sync":
        return sync_fn()
    return anyio.run(async_fn, backend=mode)


def _connect_with_scripted(
    mode: str,
    policy: Policy,
    host: str,
    port: int,
    *,
    table: Mapping[str, Sequence[str]] | None = None,
    responses: Mapping[tuple[str, int], bytes | Sequence[bytes]] | None = None,
    timeout: float | None = None,
) -> tuple[Any, Any, list[tuple[str, int, float | None]]]:
    resp_map = (
        dict(responses)
        if responses is not None
        else {("127.0.0.1", port): _OK_RESPONSE, ("93.184.216.34", port): _OK_RESPONSE}
    )
    resolver_table = dict(table) if table is not None else {}

    if mode == "sync":
        resolver = fake_resolver(resolver_table)
        inner = ScriptedBackend(resp_map)
        backend = SafeNetworkBackend(policy, resolver=resolver, inner=inner)
        stream = backend.connect_tcp(host, port, timeout=timeout)
        return stream, resolver, inner.dials

    async_resolver = async_fake_resolver(resolver_table)
    async_inner = AsyncScriptedBackend(resp_map)
    async_backend = SafeAsyncNetworkBackend(policy, resolver=async_resolver, inner=async_inner)

    async def _run() -> httpcore.AsyncNetworkStream:
        return await async_backend.connect_tcp(host, port, timeout=timeout)

    stream_async = anyio.run(_run, backend=mode)
    return stream_async, async_resolver, async_inner.dials


def test_literal_never_resolves(mode: str) -> None:
    """FR-05 / T3"""
    policy = Policy(allow_networks=["127.0.0.0/8"])
    stream, resolver, dials = _connect_with_scripted(mode, policy, "127.0.0.1", 80)
    assert isinstance(stream, DeadlineStream if mode == "sync" else AsyncDeadlineStream)
    assert sum(resolver.calls.values()) == 0
    assert dials == [("127.0.0.1", 80, None)]


def test_legacy_literal_dials_parsed_value(mode: str) -> None:
    """FR-04 / FR-05 / T3"""
    policy = Policy(allow_networks=["127.0.0.0/8"])
    _, resolver, dials = _connect_with_scripted(mode, policy, "2130706433", 80)
    assert sum(resolver.calls.values()) == 0
    assert dials == [("127.0.0.1", 80, None)]


@pytest.mark.parametrize(
    "host",
    [
        pytest.param("\uff11\uff12\uff17.\uff10.\uff10.\uff11", id="fullwidth-ipv4"),
        pytest.param("127\u30020\u30020\u30021", id="ideographic-dots"),
        pytest.param("\uff10\uff58\uff17\uff46.\uff11", id="fullwidth-hex-short"),
    ],
)
def test_non_ascii_numeric_host_treated_as_literal_without_dns(mode: str, host: str) -> None:
    """FR-04 / T3"""
    resolver_sync = fake_resolver({host: ["93.184.216.34"]})
    resolver_async = async_fake_resolver({host: ["93.184.216.34"]})
    inner_sync = ScriptedBackend({("127.0.0.1", 80): _OK_RESPONSE})
    inner_async = AsyncScriptedBackend({("127.0.0.1", 80): _OK_RESPONSE})
    sync_backend = SafeNetworkBackend(Policy(), resolver=resolver_sync, inner=inner_sync)
    async_backend = SafeAsyncNetworkBackend(Policy(), resolver=resolver_async, inner=inner_async)

    with pytest.raises(BlockedAddressError):
        _run_mode(
            mode,
            lambda: sync_backend.connect_tcp(host, 80),
            lambda: async_backend.connect_tcp(host, 80),
        )
    assert sum((resolver_sync if mode == "sync" else resolver_async).calls.values()) == 0
    assert (inner_sync if mode == "sync" else inner_async).dials == []

    policy_allow = Policy(allow_networks=["127.0.0.0/8"])
    _, resolver_allow, dials_allow = _connect_with_scripted(mode, policy_allow, host, 80)
    assert sum(resolver_allow.calls.values()) == 0
    assert dials_allow == [("127.0.0.1", 80, None)]


def test_name_resolved_once_and_dialled_by_ip(mode: str) -> None:
    """FR-05 / T7"""
    policy = Policy(allow_networks=["127.0.0.0/8"])
    _, resolver, dials = _connect_with_scripted(
        mode,
        policy,
        "pub.test",
        80,
        table={"pub.test": ["127.0.0.1"]},
    )
    assert resolver.calls == {"pub.test": 1}
    assert dials == [("127.0.0.1", 80, None)]


def test_private_answer_blocked_before_dial(mode: str) -> None:
    """FR-01 / T6"""
    resolver_sync = fake_resolver({"evil.test": ["10.0.0.1"]})
    resolver_async = async_fake_resolver({"evil.test": ["10.0.0.1"]})
    inner_sync = ScriptedBackend({})
    inner_async = AsyncScriptedBackend({})
    sync_backend = SafeNetworkBackend(Policy(), resolver=resolver_sync, inner=inner_sync)
    async_backend = SafeAsyncNetworkBackend(Policy(), resolver=resolver_async, inner=inner_async)

    with pytest.raises(BlockedAddressError) as exc_info:
        _run_mode(
            mode,
            lambda: sync_backend.connect_tcp("evil.test", 80),
            lambda: async_backend.connect_tcp("evil.test", 80),
        )
    assert exc_info.value.address == "10.0.0.1"
    assert (inner_sync if mode == "sync" else inner_async).dials == []


def test_split_answer_blocked(mode: str) -> None:
    """FR-05 / T8"""
    resolver_sync = fake_resolver({"split.test": ["93.184.216.34", "127.0.0.1"]})
    resolver_async = async_fake_resolver({"split.test": ["93.184.216.34", "127.0.0.1"]})
    inner_sync = ScriptedBackend({("93.184.216.34", 80): _OK_RESPONSE})
    inner_async = AsyncScriptedBackend({("93.184.216.34", 80): _OK_RESPONSE})
    sync_backend = SafeNetworkBackend(Policy(), resolver=resolver_sync, inner=inner_sync)
    async_backend = SafeAsyncNetworkBackend(Policy(), resolver=resolver_async, inner=inner_async)

    with pytest.raises(BlockedAddressError) as exc_info:
        _run_mode(
            mode,
            lambda: sync_backend.connect_tcp("split.test", 80),
            lambda: async_backend.connect_tcp("split.test", 80),
        )
    assert exc_info.value.address == "127.0.0.1"
    assert (inner_sync if mode == "sync" else inner_async).dials == []


@pytest.mark.parametrize(
    ("host", "expected_reason"),
    [
        pytest.param("4294967296", "malformed numeric host", id="overflow-numeric"),
        pytest.param(
            "\uff11\uff12\uff17.\uff10.\uff10.\uff12\uff15\uff16",
            "malformed numeric host",
            id="fullwidth-overflow",
        ),
        pytest.param("1..2.3", "malformed numeric host", id="empty-numeric-part"),
        pytest.param("[::1", "malformed numeric host", id="unclosed-ipv6-bracket"),
        pytest.param("xn--a.example", "invalid host", id="invalid-idna"),
        pytest.param("foo%bar.example", "invalid host", id="percent-in-hostname"),
        pytest.param("", "empty host", id="empty"),
    ],
)
def test_malformed_numeric_host_blocked(mode: str, host: str, expected_reason: str) -> None:
    """FR-04 / T3"""
    resolver_sync = fake_resolver({})
    resolver_async = async_fake_resolver({})
    inner_sync = ScriptedBackend({})
    inner_async = AsyncScriptedBackend({})
    sync_backend = SafeNetworkBackend(Policy(), resolver=resolver_sync, inner=inner_sync)
    async_backend = SafeAsyncNetworkBackend(Policy(), resolver=resolver_async, inner=inner_async)

    with pytest.raises(BlockedHostError) as exc_info:
        _run_mode(
            mode,
            lambda: sync_backend.connect_tcp(host, 80),
            lambda: async_backend.connect_tcp(host, 80),
        )
    assert exc_info.value.reason == expected_reason
    assert sum((resolver_sync if mode == "sync" else resolver_async).calls.values()) == 0
    assert (inner_sync if mode == "sync" else inner_async).dials == []


def test_falls_through_to_next_address(mode: str) -> None:
    """FR-05"""
    stream, _, dials = _connect_with_scripted(
        mode,
        Policy(),
        "multi.test",
        80,
        table={"multi.test": ["93.184.216.34", "93.184.216.35"]},
        responses={("93.184.216.35", 80): _OK_RESPONSE},
    )
    assert isinstance(stream, DeadlineStream if mode == "sync" else AsyncDeadlineStream)
    assert dials == [("93.184.216.34", 80, None), ("93.184.216.35", 80, None)]


def test_all_addresses_fail_reraises_last(mode: str) -> None:
    """FR-05"""
    attempts = 0

    def _fail(_host: str, _port: int, _timeout: float | None) -> Any:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise httpcore.ConnectError("first failed")
        raise httpcore.ConnectTimeout("second timed out")

    resolver_sync = fake_resolver({"fail.test": ["93.184.216.34", "93.184.216.35"]})
    resolver_async = async_fake_resolver({"fail.test": ["93.184.216.34", "93.184.216.35"]})
    inner_sync = _ScriptedFailingBackend(_fail)
    inner_async = _AsyncScriptedFailingBackend(_fail)
    sync_backend = SafeNetworkBackend(Policy(), resolver=resolver_sync, inner=inner_sync)
    async_backend = SafeAsyncNetworkBackend(Policy(), resolver=resolver_async, inner=inner_async)

    with pytest.raises(httpcore.ConnectTimeout, match="second timed out"):
        _run_mode(
            mode,
            lambda: sync_backend.connect_tcp("fail.test", 80),
            lambda: async_backend.connect_tcp("fail.test", 80),
        )
    dials = inner_sync.dials if mode == "sync" else inner_async.dials
    assert [d[0] for d in dials] == ["93.184.216.34", "93.184.216.35"]


def test_returns_deadline_stream(mode: str) -> None:
    """FR-17 / M3"""
    stream, _, _ = _connect_with_scripted(
        mode,
        Policy(),
        "ok.test",
        80,
        table={"ok.test": ["93.184.216.34"]},
    )
    if mode == "sync":
        assert isinstance(stream, DeadlineStream)
        stream.close()
    else:
        assert isinstance(stream, AsyncDeadlineStream)
        anyio.run(stream.aclose, backend=mode)


def test_unix_socket_refused(mode: str) -> None:
    """FR-21 / T18"""
    with pytest.raises(BlockedRequestError, match="unix sockets"):
        _run_mode(
            mode,
            lambda: SafeNetworkBackend(Policy()).connect_unix_socket("test.sock"),
            lambda: SafeAsyncNetworkBackend(Policy()).connect_unix_socket("test.sock"),
        )


def test_backend_receives_origin_hostname(mode: str, http_srv: ServerInfo) -> None:
    """FR-05 / ADR-0001"""
    policy = Policy(allow_networks=["127.0.0.0/8"], allowed_ports={http_srv.port})
    url = f"http://pub.test:{http_srv.port}/ok"

    if mode == "sync":
        resolver = fake_resolver({"pub.test": ["127.0.0.1"]})
        inner = RecordingBackend()
        backend = SafeNetworkBackend(policy, resolver=resolver, inner=inner)
        with httpcore.ConnectionPool(network_backend=backend) as pool:
            resp = pool.request("GET", url)
        assert resp.status == 200
        assert resp.content == b"ok"
        assert resolver.calls == {"pub.test": 1}
        assert len(inner.dials) == 1
        assert inner.dials[0][:2] == ("127.0.0.1", http_srv.port)
    else:
        async_resolver = async_fake_resolver({"pub.test": ["127.0.0.1"]})
        async_inner = AsyncRecordingBackend()
        async_backend = SafeAsyncNetworkBackend(policy, resolver=async_resolver, inner=async_inner)

        async def _run() -> httpcore.Response:
            async with httpcore.AsyncConnectionPool(network_backend=async_backend) as pool:
                return await pool.request("GET", url)

        resp = anyio.run(_run, backend=mode)
        assert resp.status == 200
        assert resp.content == b"ok"
        assert async_resolver.calls == {"pub.test": 1}
        assert len(async_inner.dials) == 1
        assert async_inner.dials[0][:2] == ("127.0.0.1", http_srv.port)


def test_deadline_checked_before_each_attempt(mode: str, fake_clock: _FakeClock) -> None:
    """FR-17 / M3"""

    def _fail_and_advance(_host: str, _port: int, _timeout: float | None) -> Any:
        fake_clock.advance(5.0)
        raise httpcore.ConnectError("first failed")

    resolver_sync = fake_resolver({"multi.test": ["93.184.216.34", "93.184.216.35"]})
    resolver_async = async_fake_resolver({"multi.test": ["93.184.216.34", "93.184.216.35"]})
    inner_sync = _ScriptedFailingBackend(_fail_and_advance)
    inner_async = _AsyncScriptedFailingBackend(_fail_and_advance)
    sync_backend = SafeNetworkBackend(Policy(), resolver=resolver_sync, inner=inner_sync)
    async_backend = SafeAsyncNetworkBackend(Policy(), resolver=resolver_async, inner=inner_async)
    deadline = Deadline.start(3.0)

    with use_deadline(deadline), pytest.raises(TotalTimeoutError):
        _run_mode(
            mode,
            lambda: sync_backend.connect_tcp("multi.test", 80, timeout=10.0),
            lambda: async_backend.connect_tcp("multi.test", 80, timeout=10.0),
        )
    dials = inner_sync.dials if mode == "sync" else inner_async.dials
    assert len(dials) == 1
    assert dials[0][0] == "93.184.216.34"


def test_connect_timeout_clamped_to_deadline(mode: str, fake_clock: _FakeClock) -> None:
    """FR-17 / M3"""
    deadline = Deadline.start(5.0)
    fake_clock.advance(3.5)

    with use_deadline(deadline):
        _, _, dials = _connect_with_scripted(
            mode,
            Policy(),
            "93.184.216.34",
            80,
            timeout=10.0,
        )
    assert dials == [("93.184.216.34", 80, 1.5)]

    fake_clock.advance(1.5)
    resolver_sync = fake_resolver({"never.test": ["93.184.216.34"]})
    resolver_async = async_fake_resolver({"never.test": ["93.184.216.34"]})
    sync_backend = SafeNetworkBackend(Policy(), resolver=resolver_sync)
    async_backend = SafeAsyncNetworkBackend(Policy(), resolver=resolver_async)
    with use_deadline(deadline), pytest.raises(TotalTimeoutError):
        _run_mode(
            mode,
            lambda: sync_backend.connect_tcp("never.test", 80),
            lambda: async_backend.connect_tcp("never.test", 80),
        )
    assert sum((resolver_sync if mode == "sync" else resolver_async).calls.values()) == 0


def test_resolution_timeout_clamped_to_deadline(
    mode: str,
    fake_clock: _FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-17 / M3"""
    import pinhttpx._backend as backend_mod

    recorded: list[tuple[str, int, float | None]] = []

    def _rec_resolve(
        _resolver: Any,
        host: str,
        port: int,
        timeout: float | None,
    ) -> list[str]:
        recorded.append((host, port, timeout))
        return ["93.184.216.34"]

    async def _rec_resolve_async(
        _resolver: Any,
        host: str,
        port: int,
        timeout: float | None,
    ) -> list[str]:
        recorded.append((host, port, timeout))
        return ["93.184.216.34"]

    monkeypatch.setattr(backend_mod, "resolve_bounded", _rec_resolve)
    monkeypatch.setattr(backend_mod, "resolve_bounded_async", _rec_resolve_async)

    deadline = Deadline.start(5.0)
    fake_clock.advance(3.5)

    with use_deadline(deadline):
        if mode == "sync":
            backend = SafeNetworkBackend(
                Policy(),
                inner=ScriptedBackend({("93.184.216.34", 80): _OK_RESPONSE}),
            )
            backend.connect_tcp("name.test", 80, timeout=10.0)
        else:
            async_backend = SafeAsyncNetworkBackend(
                Policy(),
                inner=AsyncScriptedBackend({("93.184.216.34", 80): _OK_RESPONSE}),
            )
            anyio.run(
                lambda: async_backend.connect_tcp("name.test", 80, timeout=10.0),
                backend=mode,
            )

    assert recorded == [("name.test", 80, 1.5)]


def test_sleep_delegates(mode: str) -> None:
    """ARCHITECTURE 3.3"""
    inner_sync = _ScriptedFailingBackend(lambda *_args: _RecordingStream())
    inner_async = _AsyncScriptedFailingBackend(lambda *_args: _AsyncRecordingStream())
    _run_mode(
        mode,
        lambda: SafeNetworkBackend(Policy(), inner=inner_sync).sleep(0.25),
        lambda: SafeAsyncNetworkBackend(Policy(), inner=inner_async).sleep(0.25),
    )
    dials = inner_sync.dials if mode == "sync" else inner_async.dials
    assert dials == [("__sleep__", 0, 0.25)]
