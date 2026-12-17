"""Rebinding-safe httpcore network backends and deadline-enforcing stream wrappers."""

from __future__ import annotations

import ssl
from collections.abc import Iterable
from typing import Any

import httpcore

from pinhttpx._deadline import Deadline, current_deadline
from pinhttpx._errors import BlockedAddressError
from pinhttpx._ip import IPAddress, coerce_ip, unwrap_mapped
from pinhttpx._policy import Policy

__all__ = [
    "AsyncDeadlineStream",
    "DeadlineStream",
    "validate_addresses",
]


def _deadline_timeout(timeout: float | None) -> tuple[Deadline | None, float | None]:
    deadline = current_deadline()
    if deadline is not None:
        deadline.check()
        return deadline, deadline.clamp(timeout)
    return None, timeout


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
        _, clamped = _deadline_timeout(timeout)
        tls_stream = self._inner.start_tls(
            ssl_context,
            server_hostname=server_hostname,
            timeout=clamped,
        )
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
        _, clamped = _deadline_timeout(timeout)
        tls_stream = await self._inner.start_tls(
            ssl_context,
            server_hostname=server_hostname,
            timeout=clamped,
        )
        return AsyncDeadlineStream(tls_stream)

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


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
