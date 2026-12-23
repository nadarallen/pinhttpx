from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from typing import Any

import anyio
import httpx
import pytest
import trustme

from pinhttpx import Policy, SafeAsyncClient, SafeAsyncTransport, SafeClient, SafeTransport
from tests._fakes import async_fake_resolver, fake_resolver
from tests._servers import ServerInfo, http_server


@pytest.fixture(params=["sync", "asyncio", "trio"])
def mode(request: pytest.FixtureRequest) -> str:
    """Parametrize integration tests across sync, asyncio, and trio backends."""
    return str(request.param)


@pytest.fixture(scope="module")
def http_srv() -> Iterator[ServerInfo]:
    """Provide a module-scoped local HTTP/1.1 test server."""
    with http_server() as info:
        yield info


@pytest.fixture(scope="session")
def ca() -> trustme.CA:
    """Provide a session-scoped trustme CA for local TLS server tests."""
    return trustme.CA()


def run(
    mode: str,
    policy: Policy,
    method: str,
    url: str,
    *,
    resolver_table: Mapping[str, Sequence[str]] | None = None,
    inner: Any = None,
    **client_kwargs: Any,
) -> httpx.Response:
    """Execute one request via ``SafeClient`` or ``SafeAsyncClient`` in ``mode``."""
    kwargs = dict(client_kwargs)
    if mode == "sync":
        if resolver_table is not None and "resolver" not in kwargs:
            kwargs["resolver"] = fake_resolver(resolver_table)
        with SafeClient(policy, **kwargs) as client:
            if inner is not None:
                transport = client._transport
                assert isinstance(transport, SafeTransport)
                transport._pool._network_backend._inner = inner  # type: ignore[attr-defined]
            return client.request(method, url)

    async def _run() -> httpx.Response:
        if resolver_table is not None and "resolver" not in kwargs:
            kwargs["resolver"] = async_fake_resolver(resolver_table)
        async with SafeAsyncClient(policy, **kwargs) as client:
            if inner is not None:
                transport = client._transport
                assert isinstance(transport, SafeAsyncTransport)
                transport._pool._network_backend._inner = inner  # type: ignore[attr-defined]
            return await client.request(method, url)

    return anyio.run(_run, backend=mode)


# loopback_policy(port) lands in MS3 once Policy is implemented.
