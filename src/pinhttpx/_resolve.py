"""DNS resolution types, system resolvers, and bounded-timeout wrappers."""

from __future__ import annotations

import concurrent.futures
import socket
from collections.abc import Awaitable, Callable, Iterable, Sequence
from typing import Any

import anyio
import httpcore

__all__ = [
    "AsyncResolver",
    "Resolver",
    "resolve_bounded",
    "resolve_bounded_async",
    "system_async_resolver",
    "system_resolver",
]

Resolver = Callable[[str, int], Sequence[str]]
AsyncResolver = Callable[[str, int], Awaitable[Sequence[str]]]

_DNS_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=8,
    thread_name_prefix="pinhttpx-dns",
)


def _extract_addresses(
    infos: Iterable[tuple[Any, Any, Any, Any, tuple[Any, ...]]],
) -> list[str]:
    seen: dict[str, None] = {}
    for family, _, _, _, sockaddr in infos:
        if family in (socket.AF_INET, socket.AF_INET6) and isinstance(sockaddr[0], str):
            seen.setdefault(sockaddr[0], None)
    return list(seen)


def system_resolver(host: str, port: int) -> Sequence[str]:
    """Resolve ``host`` and ``port`` synchronously using ``socket.getaddrinfo``."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return _extract_addresses(infos)


async def system_async_resolver(host: str, port: int) -> Sequence[str]:
    """Resolve ``host`` and ``port`` asynchronously using ``anyio.getaddrinfo``."""
    infos = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return _extract_addresses(infos)


def resolve_bounded(
    resolver: Resolver,
    host: str,
    port: int,
    timeout: float | None,
) -> Sequence[str]:
    """Run ``resolver(host, port)`` bounded by ``timeout``, mapping timeouts and ``gaierror``."""
    if timeout is None:
        try:
            return resolver(host, port)
        except socket.gaierror as exc:
            raise httpcore.ConnectError(f"DNS resolution failed for {host}: {exc}") from exc

    if timeout <= 0:
        raise httpcore.ConnectTimeout(f"DNS resolution timed out for {host}")

    future = _DNS_EXECUTOR.submit(resolver, host, port)
    try:
        return future.result(timeout=timeout)
    except (concurrent.futures.TimeoutError, TimeoutError) as exc:
        future.cancel()
        raise httpcore.ConnectTimeout(f"DNS resolution timed out for {host}") from exc
    except socket.gaierror as exc:
        raise httpcore.ConnectError(f"DNS resolution failed for {host}: {exc}") from exc


async def resolve_bounded_async(
    resolver: AsyncResolver,
    host: str,
    port: int,
    timeout: float | None,
) -> Sequence[str]:
    """Run ``resolver(host, port)`` asynchronously, bounded by ``timeout``."""
    if timeout is not None and timeout <= 0:
        raise httpcore.ConnectTimeout(f"DNS resolution timed out for {host}")

    try:
        with anyio.fail_after(timeout):
            return await resolver(host, port)
    except TimeoutError as exc:
        raise httpcore.ConnectTimeout(f"DNS resolution timed out for {host}") from exc
    except socket.gaierror as exc:
        raise httpcore.ConnectError(f"DNS resolution failed for {host}: {exc}") from exc
