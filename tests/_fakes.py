from __future__ import annotations

import ssl
import time
from collections import Counter, deque
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

import anyio
import anyio.lowlevel
import httpcore

DialRecord = tuple[str, int, float | None]


class RecordingBackend(httpcore.NetworkBackend):
    """Sync backend that records connect_tcp dials and delegates to an inner backend."""

    def __init__(self, inner: httpcore.NetworkBackend | None = None) -> None:
        self._inner = inner if inner is not None else httpcore.SyncBackend()
        self.dials: list[DialRecord] = []

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        self.dials.append((host, port, timeout))
        return self._inner.connect_tcp(
            host,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        return self._inner.connect_unix_socket(
            path,
            timeout=timeout,
            socket_options=socket_options,
        )

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class AsyncRecordingBackend(httpcore.AsyncNetworkBackend):
    """Async backend that records connect_tcp dials and delegates to an inner backend."""

    def __init__(self, inner: httpcore.AsyncNetworkBackend | None = None) -> None:
        self._inner = inner if inner is not None else httpcore.AnyIOBackend()
        self.dials: list[DialRecord] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self.dials.append((host, port, timeout))
        return await self._inner.connect_tcp(
            host,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        return await self._inner.connect_unix_socket(
            path,
            timeout=timeout,
            socket_options=socket_options,
        )

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _ScriptedStream(httpcore.NetworkStream):
    """In-memory sync network stream serving canned HTTP bytes."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._offset = 0
        self._closed = False
        self.written = bytearray()

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        if self._closed or self._offset >= len(self._payload):
            return b""
        chunk = self._payload[self._offset : self._offset + max_bytes]
        self._offset += len(chunk)
        return chunk

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        if self._closed:
            raise httpcore.WriteError("stream closed")
        self.written.extend(buffer)

    def close(self) -> None:
        self._closed = True

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        return self

    def get_extra_info(self, info: str) -> Any:
        return None


class _AsyncScriptedStream(httpcore.AsyncNetworkStream):
    """In-memory async network stream serving canned HTTP bytes."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._offset = 0
        self._closed = False
        self.written = bytearray()

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        await anyio.lowlevel.checkpoint()
        if self._closed or self._offset >= len(self._payload):
            return b""
        chunk = self._payload[self._offset : self._offset + max_bytes]
        self._offset += len(chunk)
        return chunk

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        await anyio.lowlevel.checkpoint()
        if self._closed:
            raise httpcore.WriteError("stream closed")
        self.written.extend(buffer)

    async def aclose(self) -> None:
        await anyio.lowlevel.checkpoint()
        self._closed = True

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        await anyio.lowlevel.checkpoint()
        return self

    def get_extra_info(self, info: str) -> Any:
        return None


def _build_response_queues(
    responses: Mapping[tuple[str, int], bytes | Sequence[bytes]],
) -> dict[tuple[str, int], bytes | deque[bytes]]:
    queues: dict[tuple[str, int], bytes | deque[bytes]] = {}
    for key, value in responses.items():
        if isinstance(value, (bytes, bytearray)):
            queues[key] = bytes(value)
        else:
            queues[key] = deque(value)
    return queues


def _next_payload(
    queues: dict[tuple[str, int], bytes | deque[bytes]],
    host: str,
    port: int,
) -> bytes:
    key = (host, port)
    if key not in queues:
        raise httpcore.ConnectError(f"no scripted response for {key}")
    entry = queues[key]
    if isinstance(entry, bytes):
        return entry
    if not entry:
        raise httpcore.ConnectError(f"scripted responses exhausted for {key}")
    return entry.popleft()


class ScriptedBackend(httpcore.NetworkBackend):
    """Sync backend serving canned raw HTTP responses keyed by (ip, port)."""

    def __init__(self, responses: Mapping[tuple[str, int], bytes | Sequence[bytes]]) -> None:
        self._queues = _build_response_queues(responses)
        self.dials: list[DialRecord] = []

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        self.dials.append((host, port, timeout))
        return _ScriptedStream(_next_payload(self._queues, host, port))

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        raise httpcore.ConnectError("unix sockets not supported in ScriptedBackend")

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


class AsyncScriptedBackend(httpcore.AsyncNetworkBackend):
    """Async backend serving canned raw HTTP responses keyed by (ip, port)."""

    def __init__(self, responses: Mapping[tuple[str, int], bytes | Sequence[bytes]]) -> None:
        self._queues = _build_response_queues(responses)
        self.dials: list[DialRecord] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        await anyio.lowlevel.checkpoint()
        self.dials.append((host, port, timeout))
        return _AsyncScriptedStream(_next_payload(self._queues, host, port))

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        await anyio.lowlevel.checkpoint()
        raise httpcore.ConnectError("unix sockets not supported in AsyncScriptedBackend")

    async def sleep(self, seconds: float) -> None:
        await anyio.sleep(seconds)


class SlowConnectBackend(httpcore.NetworkBackend):
    """Sync backend that sleeps up to delay and fails with ConnectTimeout or ConnectError."""

    def __init__(self, delay: float) -> None:
        self.delay = delay
        self.dials: list[DialRecord] = []

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        self.dials.append((host, port, timeout))
        if timeout is not None and timeout < self.delay:
            time.sleep(max(0.0, timeout))
            raise httpcore.ConnectTimeout("connect timed out")
        time.sleep(self.delay)
        raise httpcore.ConnectError("connect failed")

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        raise httpcore.ConnectError("unix sockets not supported in SlowConnectBackend")

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


class AsyncSlowConnectBackend(httpcore.AsyncNetworkBackend):
    """Async backend that sleeps up to delay and fails with ConnectTimeout or ConnectError."""

    def __init__(self, delay: float) -> None:
        self.delay = delay
        self.dials: list[DialRecord] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self.dials.append((host, port, timeout))
        if timeout is not None and timeout < self.delay:
            await anyio.sleep(max(0.0, timeout))
            raise httpcore.ConnectTimeout("connect timed out")
        await anyio.sleep(self.delay)
        raise httpcore.ConnectError("connect failed")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        await anyio.lowlevel.checkpoint()
        raise httpcore.ConnectError("unix sockets not supported in AsyncSlowConnectBackend")

    async def sleep(self, seconds: float) -> None:
        await anyio.sleep(seconds)


class FakeResolver:
    """Sync lookup-table resolver that counts calls per host."""

    def __init__(self, table: Mapping[str, Sequence[str]]) -> None:
        self._table = dict(table)
        self.calls: Counter[str] = Counter()

    def __call__(self, host: str, port: int) -> list[str]:
        self.calls[host] += 1
        if host not in self._table:
            raise httpcore.ConnectError(f"unknown host: {host}")
        return list(self._table[host])


class AsyncFakeResolver:
    """Async lookup-table resolver that counts calls per host."""

    def __init__(self, table: Mapping[str, Sequence[str]]) -> None:
        self._table = dict(table)
        self.calls: Counter[str] = Counter()

    async def __call__(self, host: str, port: int) -> list[str]:
        await anyio.lowlevel.checkpoint()
        self.calls[host] += 1
        if host not in self._table:
            raise httpcore.ConnectError(f"unknown host: {host}")
        return list(self._table[host])


def fake_resolver(table: Mapping[str, Sequence[str]]) -> FakeResolver:
    """Create a sync fake resolver backed by a host-to-addresses table."""
    return FakeResolver(table)


def async_fake_resolver(table: Mapping[str, Sequence[str]]) -> AsyncFakeResolver:
    """Create an async fake resolver backed by a host-to-addresses table."""
    return AsyncFakeResolver(table)


class FlipResolver:
    """Sync resolver returning `first` on call 1 and `second` on later calls."""

    def __init__(self, first: Sequence[str], second: Sequence[str]) -> None:
        self._first = list(first)
        self._second = list(second)
        self.calls: Counter[str] = Counter()
        self._total = 0

    def __call__(self, host: str, port: int) -> list[str]:
        self.calls[host] += 1
        self._total += 1
        if self._total == 1:
            return list(self._first)
        return list(self._second)


class AsyncFlipResolver:
    """Async resolver returning `first` on call 1 and `second` on later calls."""

    def __init__(self, first: Sequence[str], second: Sequence[str]) -> None:
        self._first = list(first)
        self._second = list(second)
        self.calls: Counter[str] = Counter()
        self._total = 0

    async def __call__(self, host: str, port: int) -> list[str]:
        await anyio.lowlevel.checkpoint()
        self.calls[host] += 1
        self._total += 1
        if self._total == 1:
            return list(self._first)
        return list(self._second)


class SlowResolver:
    """Sync resolver that sleeps `delay` seconds before returning."""

    def __init__(self, delay: float, answers: Sequence[str] = ("93.184.216.34",)) -> None:
        self.delay = delay
        self._answers = list(answers)
        self.calls: Counter[str] = Counter()

    def __call__(self, host: str, port: int) -> list[str]:
        self.calls[host] += 1
        time.sleep(self.delay)
        return list(self._answers)


class AsyncSlowResolver:
    """Async resolver that sleeps `delay` seconds before returning."""

    def __init__(self, delay: float, answers: Sequence[str] = ("93.184.216.34",)) -> None:
        self.delay = delay
        self._answers = list(answers)
        self.calls: Counter[str] = Counter()

    async def __call__(self, host: str, port: int) -> list[str]:
        self.calls[host] += 1
        await anyio.sleep(self.delay)
        return list(self._answers)
