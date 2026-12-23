from __future__ import annotations

import ssl
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest
import trustme

from pinhttpx import Policy, SafeAsyncClient, SafeClient, TotalTimeoutError
from tests._fakes import AsyncFakeResolver, FakeResolver
from tests._servers import ServerInfo, tls_server
from tests.conftest import run

_RESOLVER_TABLE = {
    "pinned.test": ["127.0.0.1"],
    "other.test": ["127.0.0.1"],
}


@pytest.fixture(scope="module")
def tls_srv(ca: trustme.CA) -> Iterator[ServerInfo]:
    """Run a module-scoped TLS server with a leaf cert for ``pinned.test``."""
    with tls_server(ca, "pinned.test") as info:
        yield info


def _ca_ssl_context(ca: trustme.CA) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ca.configure_trust(ctx)
    return ctx


def _loopback_policy(port: int, **overrides: Any) -> Policy:
    return Policy(allow_networks=["127.0.0.0/8"], allowed_ports={port}, **overrides)


def test_host_and_sni_are_hostname(mode: str, ca: trustme.CA, tls_srv: ServerInfo) -> None:
    """FR-05 / T16"""
    policy = _loopback_policy(tls_srv.port)
    resp = run(
        mode,
        policy,
        "GET",
        f"https://pinned.test:{tls_srv.port}/host",
        resolver_table=_RESOLVER_TABLE,
        verify=_ca_ssl_context(ca),
    )
    assert resp.status_code == 200
    assert resp.text == "pinned.test|pinned.test"


def test_wrong_hostname_fails_verification(mode: str, ca: trustme.CA, tls_srv: ServerInfo) -> None:
    """FR-05 / T16"""
    policy = _loopback_policy(tls_srv.port)
    with pytest.raises(httpx.ConnectError) as exc_info:
        run(
            mode,
            policy,
            "GET",
            f"https://other.test:{tls_srv.port}/ok",
            resolver_table=_RESOLVER_TABLE,
            verify=_ca_ssl_context(ca),
        )
    msg = str(exc_info.value).lower()
    assert "hostname" in msg or "mismatch" in msg


def test_ip_literal_https_fails_verification(
    mode: str, ca: trustme.CA, tls_srv: ServerInfo
) -> None:
    """FR-05 / T16"""
    policy = _loopback_policy(tls_srv.port)
    with pytest.raises(httpx.ConnectError):
        run(
            mode,
            policy,
            "GET",
            f"https://127.0.0.1:{tls_srv.port}/ok",
            verify=_ca_ssl_context(ca),
        )


def test_untrusted_ca_fails(mode: str, tls_srv: ServerInfo) -> None:
    """FR-05 / T16"""
    policy = _loopback_policy(tls_srv.port)
    with pytest.raises(httpx.ConnectError):
        run(
            mode,
            policy,
            "GET",
            f"https://pinned.test:{tls_srv.port}/ok",
            resolver_table=_RESOLVER_TABLE,
            verify=True,
        )


def test_custom_ssl_context_is_used(
    mode: str,
    ca: trustme.CA,
    tls_srv: ServerInfo,
    tmp_path: Path,
) -> None:
    """FR-05 / m6"""
    ca_file = tmp_path / "ca.pem"
    ca.cert_pem.write_to_path(ca_file)
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(cafile=str(ca_file))

    policy = _loopback_policy(tls_srv.port)
    resp = run(
        mode,
        policy,
        "GET",
        f"https://pinned.test:{tls_srv.port}/ok",
        resolver_table=_RESOLVER_TABLE,
        verify=ctx,
    )
    assert resp.status_code == 200
    assert resp.content == b"ok"


def test_tls_streams_are_deadline_wrapped(mode: str, ca: trustme.CA, tls_srv: ServerInfo) -> None:
    """FR-17 / M3"""
    total_timeout = 1.0
    policy = _loopback_policy(tls_srv.port, total_timeout=total_timeout)
    verify = _ca_ssl_context(ca)
    url = f"https://pinned.test:{tls_srv.port}/slowhdr?lines=8&every=0.5"

    if mode == "sync":
        with SafeClient(
            policy,
            resolver=FakeResolver(_RESOLVER_TABLE),
            verify=verify,
        ) as client:
            started = time.monotonic()
            with pytest.raises(TotalTimeoutError):
                client.get(url)
            elapsed = time.monotonic() - started
    else:

        async def _run() -> float:
            async with SafeAsyncClient(
                policy,
                resolver=AsyncFakeResolver(_RESOLVER_TABLE),
                verify=verify,
            ) as client:
                started = time.monotonic()
                with pytest.raises(TotalTimeoutError):
                    await client.get(url)
                return time.monotonic() - started

        elapsed = anyio.run(_run, backend=mode)

    assert elapsed < total_timeout + 1.0
