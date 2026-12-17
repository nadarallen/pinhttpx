from __future__ import annotations

import ssl
import time
from dataclasses import dataclass
from typing import Any

import anyio
import httpcore
import pytest

from pinhttpx import BlockedAddressError, Policy, TotalTimeoutError
from pinhttpx._backend import AsyncDeadlineStream, DeadlineStream, validate_addresses
from pinhttpx._deadline import Deadline, use_deadline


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
