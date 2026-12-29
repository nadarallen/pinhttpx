from __future__ import annotations

import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest
from examples import fastapi_webhook, link_preview, ssrf_demo

from pinhttpx import (
    Policy,
    ResponseTooLargeError,
    SafeAsyncClient,
    SafeAsyncTransport,
    SafeClient,
    SafeTransport,
)
from tests._fakes import (
    AsyncScriptedBackend,
    ScriptedBackend,
    async_fake_resolver,
    fake_resolver,
)

_README_PATH = Path(__file__).resolve().parent.parent / "README.md"
_PYTHON_FENCE_RE = re.compile(r"```python\n(.*?)```", re.DOTALL)


class _HtmlTitleHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    html_body: bytes = b"<html><head><title>Pinhttpx   Preview</title></head><body>ok</body></html>"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(self.html_body)))
        self.end_headers()
        self.wfile.write(self.html_body)
        self.wfile.flush()


@contextmanager
def _html_server() -> Iterator[int]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _HtmlTitleHandler)
    srv.daemon_threads = True
    port = int(srv.server_address[1])
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)


def test_fastapi_example_blocks_internal() -> None:
    """FR-01 / T9.1"""

    async def _run() -> httpx.Response:
        transport = httpx.ASGITransport(app=fastapi_webhook.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.post("/webhooks/test", params={"url": "http://127.0.0.1/"})

    response = anyio.run(_run, backend="asyncio")
    assert response.status_code == 400
    assert response.json() == {"detail": "URL not allowed"}


@pytest.mark.parametrize("url", ["http://xn--a/", "http://[::1"])
def test_fastapi_example_rejects_malformed_host(url: str) -> None:
    """T9.1"""

    async def _run() -> httpx.Response:
        transport = httpx.ASGITransport(app=fastapi_webhook.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.post("/webhooks/test", params={"url": url})

    response = anyio.run(_run, backend="asyncio")
    assert response.status_code == 400
    assert response.json() == {"detail": "URL not allowed"}


def test_fastapi_example_returns_502_on_request_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """T9.1"""
    resolver = async_fake_resolver({})

    def _fake_factory() -> SafeAsyncClient:
        return SafeAsyncClient(resolver=resolver)

    monkeypatch.setattr(fastapi_webhook, "create_client", _fake_factory)

    async def _run() -> httpx.Response:
        transport = httpx.ASGITransport(app=fastapi_webhook.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.post(
                "/webhooks/test", params={"url": "http://nonexistent.invalid/"}
            )

    response = anyio.run(_run, backend="asyncio")
    assert response.status_code == 502
    assert response.json() == {"detail": "Upstream request failed"}
    assert resolver.calls == {"nonexistent.invalid": 1}


def test_fastapi_example_allows_public(monkeypatch: pytest.MonkeyPatch) -> None:
    """FR-05 / T9.1"""
    resolver = async_fake_resolver({"webhook.test": ["93.184.216.34"]})
    backend = AsyncScriptedBackend(
        {("93.184.216.34", 80): b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\nok"}
    )

    def _fake_factory() -> SafeAsyncClient:
        client = SafeAsyncClient(resolver=resolver)
        transport = client._transport
        assert isinstance(transport, SafeAsyncTransport)
        transport._pool._network_backend._inner = backend  # type: ignore[attr-defined]
        return client

    monkeypatch.setattr(fastapi_webhook, "create_client", _fake_factory)

    async def _run() -> httpx.Response:
        transport = httpx.ASGITransport(app=fastapi_webhook.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.post("/webhooks/test", params={"url": "http://webhook.test/hook"})

    response = anyio.run(_run, backend="asyncio")
    assert response.status_code == 200
    assert response.json() == {"status": 202}
    assert resolver.calls == {"webhook.test": 1}
    assert len(backend.dials) == 1
    assert backend.dials[0][:2] == ("93.184.216.34", 80)


def test_link_preview_extracts_title() -> None:
    """FR-09 / T9.1"""
    with _html_server() as port:
        policy = Policy(
            allow_networks=["127.0.0.0/8"],
            allowed_ports={port},
            max_response_bytes=1024 * 1024,
        )
        title = link_preview.fetch_title(f"http://127.0.0.1:{port}/", policy=policy)
    assert title == "Pinhttpx Preview"


def test_link_preview_enforces_one_mib_default_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    """FR-09 / T9.1"""
    oversized_body = b"x" * (1024 * 1024 + 1)
    payload = (
        f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        f"Content-Length: {len(oversized_body)}\r\n\r\n".encode("ascii")
        + oversized_body
    )
    resolver = fake_resolver({"preview.test": ["93.184.216.34"]})
    backend = ScriptedBackend({("93.184.216.34", 80): payload})

    def _fake_client(policy: Policy | None = None, **kwargs: Any) -> SafeClient:
        client = SafeClient(policy, resolver=resolver, **kwargs)
        transport = client._transport
        assert isinstance(transport, SafeTransport)
        transport._pool._network_backend._inner = backend  # type: ignore[attr-defined]
        return client

    monkeypatch.setattr(link_preview, "SafeClient", _fake_client)

    with pytest.raises(ResponseTooLargeError) as exc_info:
        link_preview.fetch_title("http://preview.test/")
    assert exc_info.value.limit == 1024 * 1024


def test_ssrf_demo_blocks_every_trick() -> None:
    """Every case in the demo that the README shows is stopped, without using the network."""
    results = list(ssrf_demo.run(public_page=False))
    assert len(results) == len(ssrf_demo.BLOCKED_CASES) + 2
    assert [url for _, url, blocked, _ in results if not blocked] == []
    details = {label: text for label, _, _, text in results}
    reasons = ("cloud metadata", "loopback", "private network", "loopback", "loopback", "loopback")
    for (label, _), reason in zip(ssrf_demo.BLOCKED_CASES, reasons, strict=False):
        assert reason in details[label]
    assert "embeds 169.254.169.254" in details["Metadata address through NAT64"]
    assert "BlockedPortError" in details["Port that is not 80 or 443"]
    assert "BlockedSchemeError" in details["Scheme that is not http(s)"]
    assert "192.168.1.10" in details["Name with one internal DNS answer"]
    assert "cloud metadata" in details["Allowed site that redirects inside"]


def test_readme_snippets_compile() -> None:
    """T9.1"""
    content = _README_PATH.read_text(encoding="utf-8")
    snippets = _PYTHON_FENCE_RE.findall(content)
    assert snippets
    for idx, snippet in enumerate(snippets, start=1):
        compile(snippet, f"README.md#snippet-{idx}", "exec")
