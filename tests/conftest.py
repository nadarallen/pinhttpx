from __future__ import annotations

from collections.abc import Iterator

import pytest
import trustme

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


# loopback_policy(port) lands in MS3 once Policy is implemented.
# run(...) helper lands in T7.1 once SafeClient and SafeAsyncClient are implemented.
