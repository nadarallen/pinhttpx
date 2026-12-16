from __future__ import annotations

import gzip
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

import trustme


@dataclass
class ServerInfo:
    """Metadata and recorded observations for a local test server."""

    port: int
    scheme: str = "http"
    requests: list[str] = field(default_factory=list)
    last_sni: str | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def url(self, path: str = "/") -> str:
        """Build an absolute URL targeting this server."""
        if not path.startswith("/"):
            path = f"/{path}"
        return f"{self.scheme}://127.0.0.1:{self.port}{path}"

    def record_request(self, path: str) -> None:
        """Thread-safely record a requested path."""
        with self._lock:
            self.requests.append(path)


class _ScriptedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        info: ServerInfo,
    ) -> None:
        self.info = info
        super().__init__(server_address, handler_cls)

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Suppress noisy tracebacks when tests intentionally abort TLS/HTTP connections.
        return


class ScriptedHandler(BaseHTTPRequestHandler):
    """HTTP/1.1 handler exposing deterministic routes for harness and SSRF tests."""

    protocol_version = "HTTP/1.1"
    server: _ScriptedHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _consume_request_body(self) -> None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is not None:
            try:
                length = int(raw_len)
            except ValueError:
                length = 0
            if length > 0:
                self.rfile.read(length)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.wfile.flush()

    def do_HEAD(self) -> None:
        self.server.info.record_request(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", "999999999")
        self.end_headers()
        self.wfile.flush()

    def do_POST(self) -> None:
        self._consume_request_body()
        self._handle_request()

    def do_GET(self) -> None:
        self._handle_request()

    def _handle_request(self) -> None:
        self.server.info.record_request(self.path)
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        route = parsed.path

        if route == "/ok":
            self._send_bytes(200, b"ok")
        elif route == "/redirect":
            self._handle_redirect(qs)
        elif route == "/big":
            n = int(qs.get("n", ["0"])[0])
            self._send_bytes(200, b"x" * n, content_type="application/octet-stream")
        elif route == "/stream":
            n = int(qs.get("n", ["0"])[0])
            self._handle_stream(n)
        elif route == "/drip":
            n = int(qs.get("n", ["5"])[0])
            every = float(qs.get("every", ["0.1"])[0])
            self._handle_drip(n, every)
        elif route == "/slowhdr":
            lines = int(qs.get("lines", ["5"])[0])
            every = float(qs.get("every", ["0.1"])[0])
            self._handle_slowhdr(lines, every)
        elif route == "/gzip":
            self._handle_gzip()
        elif route == "/encoding":
            value = qs.get("value", [""])[0]
            headers = {"Content-Encoding": value} if "value" in qs else None
            self._send_bytes(200, b"ok", extra_headers=headers)
        elif route == "/status":
            self._handle_status(qs)
        elif route == "/host":
            self._handle_host()
        else:
            self._send_bytes(404, b"not found")

    def _handle_redirect(self, qs: dict[str, list[str]]) -> None:
        target = qs.get("to", ["/ok"])[0]
        code = int(qs.get("code", ["302"])[0])
        delay = float(qs.get("d", ["0"])[0])
        if delay > 0:
            time.sleep(delay)
        self.send_response(code)
        self.send_header("Location", target)
        self.send_header("Content-Length", "0")
        self.end_headers()
        self.wfile.flush()

    def _handle_stream(self, n: int) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(b"x" * n)
            self.wfile.flush()
        except OSError:
            pass

    def _handle_drip(self, n: int, every: float) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(n))
        self.end_headers()
        try:
            self.wfile.flush()
            for i in range(n):
                if i > 0 and every > 0:
                    time.sleep(every)
                self.wfile.write(b"x")
                self.wfile.flush()
        except OSError:
            self.close_connection = True

    def _handle_slowhdr(self, lines: int, every: float) -> None:
        try:
            self.wfile.write(b"HTTP/1.1 200 OK\r\n")
            self.wfile.flush()
            for i in range(lines):
                if every > 0:
                    time.sleep(every)
                self.wfile.write(f"X-Drip-{i}: {i}\r\n".encode("ascii"))
                self.wfile.flush()
            self.wfile.write(b"Content-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")
            self.wfile.flush()
        except OSError:
            self.close_connection = True

    def _handle_gzip(self) -> None:
        accept_encoding = self.headers.get("Accept-Encoding", "")
        if "gzip" in accept_encoding.lower() or not accept_encoding.strip():
            payload = gzip.compress(b"ok")
            self._send_bytes(
                200,
                payload,
                extra_headers={"Content-Encoding": "gzip"},
            )
        else:
            self._send_bytes(200, b"ok")

    def _handle_status(self, qs: dict[str, list[str]]) -> None:
        code = int(qs.get("code", ["200"])[0])
        cl_values = qs.get("cl")
        self.send_response(code)
        if cl_values is not None:
            self.send_header("Content-Length", cl_values[0])
        elif code not in {204, 304} and not (100 <= code < 200):
            self.send_header("Content-Length", "0")
        self.end_headers()
        self.wfile.flush()

    def _handle_host(self) -> None:
        raw_host = self.headers.get("Host", "")
        port_suffix = f":{self.server.server_port}"
        host = raw_host[: -len(port_suffix)] if raw_host.endswith(port_suffix) else raw_host
        sni = self.server.info.last_sni or ""
        self._send_bytes(200, f"{host}|{sni}".encode("ascii"))


@contextmanager
def http_server() -> Iterator[ServerInfo]:
    """Run a threaded HTTP/1.1 test server on 127.0.0.1 with an ephemeral port."""
    info = ServerInfo(port=0, scheme="http")
    srv = _ScriptedHTTPServer(("127.0.0.1", 0), ScriptedHandler, info)
    info.port = int(srv.server_address[1])
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield info
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)


@contextmanager
def tls_server(ca: trustme.CA, hostname: str) -> Iterator[ServerInfo]:
    """Run a threaded HTTPS/1.1 test server on 127.0.0.1 and record client SNI."""
    info = ServerInfo(port=0, scheme="https")
    srv = _ScriptedHTTPServer(("127.0.0.1", 0), ScriptedHandler, info)
    info.port = int(srv.server_address[1])

    cert = ca.issue_cert(hostname)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert.configure_cert(ctx)

    def _on_sni(
        _ssl_sock: ssl.SSLObject,
        server_name: str | None,
        _ssl_ctx: ssl.SSLContext,
    ) -> int | None:
        info.last_sni = server_name
        return None

    ctx.sni_callback = _on_sni
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)

    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield info
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)


@contextmanager
def blackhole_listener() -> Iterator[int]:
    """Bind and listen with backlog 0 without accepting connections."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(0)
    port = int(sock.getsockname()[1])
    try:
        yield port
    finally:
        sock.close()
