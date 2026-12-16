from __future__ import annotations

import ssl

import anyio
import httpcore
import httpx
import pytest
import trustme

from tests._fakes import (
    AsyncRecordingBackend,
    AsyncScriptedBackend,
    FlipResolver,
    RecordingBackend,
    ScriptedBackend,
    SlowConnectBackend,
    SlowResolver,
    async_fake_resolver,
    fake_resolver,
)
from tests._servers import ServerInfo, blackhole_listener, tls_server


def test_http_server_serves_ok(http_srv: ServerInfo) -> None:
    """FR-11"""
    resp = httpx.get(http_srv.url("/ok"))
    assert resp.status_code == 200
    assert resp.text == "ok"


def test_recording_backend_records_dials(http_srv: ServerInfo) -> None:
    """FR-05"""
    backend = RecordingBackend()
    stream = backend.connect_tcp("127.0.0.1", http_srv.port, timeout=2.0)
    stream.close()
    assert backend.dials == [("127.0.0.1", http_srv.port, 2.0)]


def test_fake_resolver_counts_calls() -> None:
    """FR-05"""
    resolver = fake_resolver({"example.test": ["93.184.216.34"]})
    assert resolver("example.test", 80) == ["93.184.216.34"]
    assert resolver("example.test", 443) == ["93.184.216.34"]
    assert resolver.calls["example.test"] == 2

    with pytest.raises(httpcore.ConnectError):
        resolver("missing.test", 80)


def test_flip_resolver_flips() -> None:
    """T7"""
    resolver = FlipResolver(first=["127.0.0.1"], second=["10.0.0.1"])
    assert resolver("rebinding.test", 80) == ["127.0.0.1"]
    assert resolver("rebinding.test", 80) == ["10.0.0.1"]
    assert resolver("rebinding.test", 80) == ["10.0.0.1"]
    assert resolver.calls["rebinding.test"] == 3


def test_scripted_backend_returns_canned_response() -> None:
    """FR-05"""
    canned = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    backend = ScriptedBackend({("93.184.216.34", 80): canned})
    with httpcore.ConnectionPool(network_backend=backend) as pool:
        resp = pool.request("GET", "http://93.184.216.34/")
        assert resp.status == 200
        assert resp.read() == b"ok"
    assert len(backend.dials) == 1
    assert backend.dials[0][:2] == ("93.184.216.34", 80)


def test_tls_server_records_sni_and_host(ca: trustme.CA) -> None:
    """T16"""
    with tls_server(ca, "pinned.test") as srv:
        ctx = ssl.create_default_context()
        ca.configure_trust(ctx)
        backend = RecordingBackend()
        stream = backend.connect_tcp("127.0.0.1", srv.port, timeout=2.0)
        tls_stream = stream.start_tls(ctx, server_hostname="pinned.test", timeout=2.0)
        try:
            tls_stream.write(
                b"GET /host HTTP/1.1\r\nHost: pinned.test\r\nConnection: close\r\n\r\n"
            )
            chunks: list[bytes] = []
            while True:
                data = tls_stream.read(4096, timeout=2.0)
                if not data:
                    break
                chunks.append(data)
        finally:
            tls_stream.close()
        raw = b"".join(chunks)
        assert b"200 OK" in raw
        assert raw.endswith(b"pinned.test|pinned.test")
        assert srv.last_sni == "pinned.test"


def test_async_fakes_work(http_srv: ServerInfo) -> None:
    """FR-11"""

    async def _run() -> None:
        rec = AsyncRecordingBackend()
        stream = await rec.connect_tcp("127.0.0.1", http_srv.port, timeout=2.0)
        await stream.aclose()
        assert rec.dials == [("127.0.0.1", http_srv.port, 2.0)]

        canned = b"HTTP/1.1 204 No Content\r\n\r\n"
        scripted = AsyncScriptedBackend({("93.184.216.34", 80): canned})
        async with httpcore.AsyncConnectionPool(network_backend=scripted) as pool:
            resp = await pool.request("GET", "http://93.184.216.34/")
            assert resp.status == 204

        ares = async_fake_resolver({"example.test": ["93.184.216.34"]})
        assert await ares("example.test", 80) == ["93.184.216.34"]
        assert ares.calls["example.test"] == 1

    anyio.run(_run, backend="asyncio")
    anyio.run(_run, backend="trio")


def test_slow_fakes_behave(mode: str) -> None:
    """T13"""
    assert mode in {"sync", "asyncio", "trio"}
    slow_backend = SlowConnectBackend(delay=0.05)
    with pytest.raises(httpcore.ConnectTimeout):
        slow_backend.connect_tcp("127.0.0.1", 80, timeout=0.01)
    with pytest.raises(httpcore.ConnectError):
        slow_backend.connect_tcp("127.0.0.1", 80, timeout=1.0)
    assert len(slow_backend.dials) == 2

    slow_res = SlowResolver(delay=0.01, answers=["93.184.216.34"])
    assert slow_res("example.test", 80) == ["93.184.216.34"]


def test_scripted_handler_routes(http_srv: ServerInfo) -> None:
    """FR-09 / FR-10 / FR-18"""
    head_resp = httpx.head(http_srv.url("/ok"))
    assert head_resp.status_code == 200
    assert head_resp.headers["Content-Length"] == "999999999"

    redir_resp = httpx.get(http_srv.url("/redirect?to=/ok&code=307"), follow_redirects=False)
    assert redir_resp.status_code == 307
    assert redir_resp.headers["Location"] == "/ok"

    big_resp = httpx.get(http_srv.url("/big?n=64"))
    assert big_resp.status_code == 200
    assert len(big_resp.content) == 64

    stream_resp = httpx.get(http_srv.url("/stream?n=32"))
    assert stream_resp.status_code == 200
    assert "Content-Length" not in stream_resp.headers
    assert len(stream_resp.content) == 32

    drip_resp = httpx.get(http_srv.url("/drip?n=3&every=0.001"))
    assert drip_resp.status_code == 200
    assert drip_resp.content == b"xxx"

    slowhdr_resp = httpx.get(http_srv.url("/slowhdr?lines=2&every=0.001"))
    assert slowhdr_resp.status_code == 200
    assert slowhdr_resp.text == "ok"

    gzip_resp = httpx.get(http_srv.url("/gzip"), headers={"Accept-Encoding": "gzip"})
    assert gzip_resp.status_code == 200
    assert gzip_resp.headers["Content-Encoding"] == "gzip"
    assert gzip_resp.text == "ok"

    identity_resp = httpx.get(http_srv.url("/gzip"), headers={"Accept-Encoding": "identity"})
    assert identity_resp.status_code == 200
    assert "Content-Encoding" not in identity_resp.headers
    assert identity_resp.text == "ok"

    enc_resp = httpx.get(http_srv.url("/encoding?value=identity"))
    assert enc_resp.status_code == 200
    assert enc_resp.headers["Content-Encoding"] == "identity"

    status_resp = httpx.get(http_srv.url("/status?code=204&cl=999999999"))
    assert status_resp.status_code == 204
    assert status_resp.headers["Content-Length"] == "999999999"

    with blackhole_listener() as port:
        assert port > 0
