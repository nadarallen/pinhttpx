"""Show how pinhttpx answers common SSRF tricks: ``python -m examples.ssrf_demo``.

Every blocked case is stopped on this computer. Only the last one, ``https://example.com/``,
needs an internet connection.
"""

from __future__ import annotations

import os
import sys
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx

from pinhttpx import Policy, SafeClient, SSRFError, TotalTimeoutError

METADATA_URL = "http://169.254.169.254/latest/meta-data/"

BLOCKED_CASES: tuple[tuple[str, str], ...] = (
    ("Cloud metadata address", METADATA_URL),
    ("Loopback address", "http://127.0.0.1/admin"),
    ("Private network", "http://10.0.0.5/internal-api"),
    ("Decimal spelling of 127.0.0.1", "http://2130706433/"),
    ("Hex spelling of 127.0.0.1", "http://0x7f.1/"),
    ("IPv4 hidden inside IPv6", "http://[::ffff:127.0.0.1]/"),
    ("Metadata address through NAT64", "http://[64:ff9b::a9fe:a9fe]/"),
    ("Port that is not 80 or 443", "http://example.com:6379/"),
    ("Scheme that is not http(s)", "ftp://example.com/file"),
)


class _RedirectHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        self.send_response(302)
        self.send_header("Location", METADATA_URL)
        self.send_header("Content-Length", "0")
        self.end_headers()


@contextmanager
def _redirecting_server() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/"
    finally:
        server.shutdown()
        server.server_close()


def _internal_answer(host: str, port: int) -> Sequence[str]:
    """Stand in for a DNS server whose public-looking name points inside the network."""
    return ["93.184.215.14", "192.168.1.10"]


def outcome(client: SafeClient, url: str) -> tuple[bool, str]:
    """Return whether the request was blocked, and one line that says what happened."""
    try:
        response = client.get(url)
    except TotalTimeoutError:
        return False, "not blocked, but took too long"
    except SSRFError as error:
        return True, f"{type(error).__name__}: {error}"
    except httpx.HTTPError as error:
        return False, f"not blocked, but failed: {type(error).__name__}"
    return False, f"HTTP {response.status_code}, {len(response.content)} bytes"


def run(*, public_page: bool = True) -> Iterator[tuple[str, str, bool, str]]:
    """Yield ``(what it tries, url, blocked, details)`` for every case."""
    with SafeClient() as client:
        for label, url in BLOCKED_CASES:
            yield (label, url, *outcome(client, url))

    name_url = "http://looks-public.example/"
    with SafeClient(resolver=_internal_answer) as client:
        yield ("Name with one internal DNS answer", name_url, *outcome(client, name_url))

    policy = Policy(allowed_ports=None, allow_networks=["127.0.0.1/32"])
    with (
        _redirecting_server() as url,
        SafeClient(policy, follow_redirects=True) as client,
    ):
        yield ("Allowed site that redirects inside", url, *outcome(client, url))

    if not public_page:
        return
    with SafeClient() as client:
        url = "https://example.com/"
        yield ("An ordinary public page", url, *outcome(client, url))


def main() -> None:
    colour = sys.stdout.isatty() or "FORCE_COLOR" in os.environ
    red, green, dim, reset = (
        ("\033[31m", "\033[32m", "\033[2m", "\033[0m") if colour else ("", "", "", "")
    )
    for label, url, blocked, details in run():
        verdict = f"{red}BLOCKED{reset}" if blocked else f"{green}PASSED {reset}"
        print(f"{verdict}  {label:<36}{url}")
        print(f"         {dim}{details}{reset}")


if __name__ == "__main__":
    main()
