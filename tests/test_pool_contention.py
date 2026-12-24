from __future__ import annotations

import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress

import anyio
import httpx
import pytest

from pinhttpx import Policy, SafeAsyncClient, TotalTimeoutError
from tests._servers import ServerInfo


@contextmanager
def _hanging_server() -> Iterator[int]:
    """Accept TCP connections on 127.0.0.1 and hold them open without replying."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    srv.settimeout(0.05)
    port = int(srv.getsockname()[1])
    stop = threading.Event()
    conns: list[socket.socket] = []

    def _accept_loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            conns.append(conn)

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop.set()
        srv.close()
        thread.join(timeout=2.0)
        for conn in conns:
            conn.close()


# A request cancelled before it is sent leaves httpx's own body asyncgen
# for the GC, which trio reports.
@pytest.mark.filterwarnings(
    # No literal colon in the pattern: pytest splits the filter on it.
    r"ignore:Exception ignored (in|while finalizing generator)\W+async_generator object "
    r"ByteStream\.__aiter__ .*:pytest.PytestUnraisableExceptionWarning"
)
@pytest.mark.slow
@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_pool_recovers_after_contended_deadlines(
    backend: str,
    http_srv: ServerInfo,
) -> None:
    """FR-17 / F1"""
    with _hanging_server() as hang_port:
        policy = Policy(
            allow_networks=["127.0.0.0/8"],
            allowed_ports={hang_port, http_srv.port},
            total_timeout=0.3,
        )
        limits = httpx.Limits(max_connections=5)

        async def _hit_hang(client: SafeAsyncClient) -> None:
            with suppress(TotalTimeoutError, httpx.TimeoutException):
                await client.get(f"http://127.0.0.1:{hang_port}/hang")

        async def _run() -> httpx.Response:
            async with SafeAsyncClient(policy, limits=limits) as client:
                for _ in range(5):
                    async with anyio.create_task_group() as tg:
                        for _ in range(10):
                            tg.start_soon(_hit_hang, client)
                return await client.get(http_srv.url("/ok"))

        resp = anyio.run(_run, backend=backend)
        assert resp.status_code == 200
