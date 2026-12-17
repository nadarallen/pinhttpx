"""Rebinding-safe httpcore network backends and deadline-enforcing stream wrappers."""

from __future__ import annotations

import ssl
import unicodedata
from collections.abc import Iterable
from typing import Any

import anyio
import httpcore

from pinhttpx._deadline import Deadline, current_deadline
from pinhttpx._errors import BlockedAddressError, BlockedHostError, BlockedRequestError
from pinhttpx._hosts import normalize_host
from pinhttpx._ip import IPAddress, coerce_ip, parse_ip_literal, unwrap_mapped
from pinhttpx._policy import Policy
from pinhttpx._resolve import (
    AsyncResolver,
    Resolver,
    resolve_bounded,
    resolve_bounded_async,
    system_async_resolver,
    system_resolver,
)

__all__ = [
    "AsyncDeadlineStream",
    "DeadlineStream",
    "SafeAsyncNetworkBackend",
    "SafeNetworkBackend",
    "validate_addresses",
]


def _clamp_for_deadline(deadline: Deadline | None, timeout: float | None) -> float | None:
    if deadline is None:
        return timeout
    deadline.check()
    return deadline.clamp(timeout)


def _deadline_timeout(timeout: float | None) -> tuple[Deadline | None, float | None]:
    deadline = current_deadline()
    return deadline, _clamp_for_deadline(deadline, timeout)


def _looks_numeric_host(host: str) -> bool:
    candidate = unicodedata.normalize("NFKC", host.strip()).replace("\u3002", ".")
    try:
        return parse_ip_literal(candidate) is not None
    except ValueError:
        return True


def _prepare_host(host: str) -> tuple[str, IPAddress | None]:
    """Normalise ``host`` (including UTS #46 mapping) before IP-literal detection."""
    try:
        normalized = normalize_host(host)
    except ValueError as exc:
        reason = "malformed numeric host" if _looks_numeric_host(host) else "invalid host"
        raise BlockedHostError(
            f"Host {host!r} is blocked ({reason}: {exc})",
            host=host,
            reason=reason,
        ) from exc
    if not normalized:
        raise BlockedHostError(
            f"Host {host!r} is blocked (empty host)",
            host=host,
            reason="empty host",
        )
    return normalized, parse_ip_literal(normalized)


def validate_addresses(
    host: str,
    addresses: Iterable[str | IPAddress],
    policy: Policy,
) -> list[str]:
    """Classify every address against ``policy`` and return deduplicated dial targets."""
    seen: dict[str, None] = {}
    for raw in addresses:
        try:
            coerced = coerce_ip(raw)
        except ValueError as exc:
            raise BlockedAddressError(host, str(raw), "unparseable address") from exc

        unwrapped = unwrap_mapped(coerced)
        reason = policy.address_denial(unwrapped)
        if reason is not None:
            raise BlockedAddressError(host, str(unwrapped), reason)

        seen.setdefault(str(unwrapped), None)

    if not seen:
        raise httpcore.ConnectError(f"no addresses returned for {host}")

    return list(seen)


class DeadlineStream(httpcore.NetworkStream):
    """Sync network stream wrapper enforcing the active ``Deadline`` on every I/O call."""

    def __init__(self, inner: httpcore.NetworkStream) -> None:
        self._inner = inner

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        _, clamped = _deadline_timeout(timeout)
        return self._inner.read(max_bytes, timeout=clamped)

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        _, clamped = _deadline_timeout(timeout)
        self._inner.write(buffer, timeout=clamped)

    def close(self) -> None:
        self._inner.close()

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        try:
            _, clamped = _deadline_timeout(timeout)
            tls_stream = self._inner.start_tls(
                ssl_context,
                server_hostname=server_hostname,
                timeout=clamped,
            )
        except BaseException:
            self._inner.close()
            raise
        return DeadlineStream(tls_stream)

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class AsyncDeadlineStream(httpcore.AsyncNetworkStream):
    """Async network stream wrapper enforcing the active ``Deadline`` on every I/O call."""

    def __init__(self, inner: httpcore.AsyncNetworkStream) -> None:
        self._inner = inner

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        _, clamped = _deadline_timeout(timeout)
        return await self._inner.read(max_bytes, timeout=clamped)

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        _, clamped = _deadline_timeout(timeout)
        await self._inner.write(buffer, timeout=clamped)

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            _, clamped = _deadline_timeout(timeout)
            tls_stream = await self._inner.start_tls(
                ssl_context,
                server_hostname=server_hostname,
                timeout=clamped,
            )
        except BaseException:
            with anyio.CancelScope(shield=True):
                await self._inner.aclose()
            raise
        return AsyncDeadlineStream(tls_stream)

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class SafeNetworkBackend(httpcore.NetworkBackend):
    """Rebinding-safe sync ``httpcore.NetworkBackend`` that dials validated IP literals."""

    def __init__(
        self,
        policy: Policy,
        resolver: Resolver | None = None,
        inner: httpcore.NetworkBackend | None = None,
    ) -> None:
        self._policy = policy
        self._resolver: Resolver = resolver if resolver is not None else system_resolver
        self._inner: httpcore.NetworkBackend = (
            inner if inner is not None else httpcore.SyncBackend()
        )

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        deadline, resolve_timeout = _deadline_timeout(timeout)
        normalized, literal = _prepare_host(host)
        candidates: Iterable[str | IPAddress]
        if literal is not None:
            candidates = (literal,)
        else:
            candidates = resolve_bounded(self._resolver, normalized, port, resolve_timeout)

        targets = validate_addresses(host, candidates, self._policy)
        last_error: httpcore.ConnectError | httpcore.ConnectTimeout = httpcore.ConnectError(
            f"no addresses returned for {host}"
        )
        for ip in targets:
            attempt_timeout = _clamp_for_deadline(deadline, timeout)
            try:
                stream = self._inner.connect_tcp(
                    ip,
                    port,
                    timeout=attempt_timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_error = exc
                continue
            return DeadlineStream(stream)
        raise last_error

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        raise BlockedRequestError("unix sockets are not permitted")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class SafeAsyncNetworkBackend(httpcore.AsyncNetworkBackend):
    """Rebinding-safe async ``httpcore.AsyncNetworkBackend`` that dials validated IP literals."""

    def __init__(
        self,
        policy: Policy,
        resolver: AsyncResolver | None = None,
        inner: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self._policy = policy
        self._resolver: AsyncResolver = resolver if resolver is not None else system_async_resolver
        self._inner: httpcore.AsyncNetworkBackend = (
            inner if inner is not None else httpcore.AnyIOBackend()
        )

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        deadline, resolve_timeout = _deadline_timeout(timeout)
        normalized, literal = _prepare_host(host)
        candidates: Iterable[str | IPAddress]
        if literal is not None:
            candidates = (literal,)
        else:
            candidates = await resolve_bounded_async(
                self._resolver,
                normalized,
                port,
                resolve_timeout,
            )

        targets = validate_addresses(host, candidates, self._policy)
        last_error: httpcore.ConnectError | httpcore.ConnectTimeout = httpcore.ConnectError(
            f"no addresses returned for {host}"
        )
        for ip in targets:
            attempt_timeout = _clamp_for_deadline(deadline, timeout)
            try:
                stream = await self._inner.connect_tcp(
                    ip,
                    port,
                    timeout=attempt_timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_error = exc
                continue
            return AsyncDeadlineStream(stream)
        raise last_error

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise BlockedRequestError("unix sockets are not permitted")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)
