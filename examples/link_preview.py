"""Fetch a web page safely and extract its HTML ``<title>`` with stdlib ``html.parser``."""

from __future__ import annotations

from html.parser import HTMLParser

from pinhttpx import Policy, SafeClient

_ONE_MIB = 1024 * 1024


class _TitleParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._chunks: list[str] = []
        self.title: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "title" and self.title is None:
            self._in_title = True
            self._chunks.clear()

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title" and self._in_title:
            self._in_title = False
            cleaned = " ".join("".join(self._chunks).split())
            self.title = cleaned or None


def fetch_title(url: str, *, policy: Policy | None = None) -> str | None:
    """Fetch ``url`` with a 1 MiB default cap and return the page ``<title>``, if present."""
    effective_policy = policy if policy is not None else Policy(max_response_bytes=_ONE_MIB)
    with SafeClient(effective_policy, follow_redirects=True) as client:
        response = client.get(url)
        response.raise_for_status()

    parser = _TitleParser()
    parser.feed(response.text)
    parser.close()
    return parser.title
