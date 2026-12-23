from __future__ import annotations

import ssl
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

import anyio
import httpx
import pytest
import trustme

from pinhttpx import (
    BlockedAddressError,
    BlockedHostError,
    BlockedPortError,
    BlockedSchemeError,
    Policy,
    SafeAsyncTransport,
    SafeTransport,
    UnsupportedContentEncodingError,
    safe_client_kwargs,
)
from tests._fakes import (
    AsyncFakeResolver,
    AsyncRecordingBackend,
    AsyncScriptedBackend,
    FakeResolver,
    RecordingBackend,
    ScriptedBackend,
)
from tests._servers import http_server, tls_server
from tests.conftest import run

_OK_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def _recording_inner(mode: str) -> RecordingBackend | AsyncRecordingBackend:
    return RecordingBackend() if mode == "sync" else AsyncRecordingBackend()


def _scripted_inner(
    mode: str,
    responses: Mapping[tuple[str, int], bytes | Sequence[bytes]],
) -> ScriptedBackend | AsyncScriptedBackend:
    return ScriptedBackend(responses) if mode == "sync" else AsyncScriptedBackend(responses)


def _resolver_for(
    mode: str, table: Mapping[str, Sequence[str]]
) -> FakeResolver | AsyncFakeResolver:
    return FakeResolver(table) if mode == "sync" else AsyncFakeResolver(table)


def _redirect_payload(code: int, location: str) -> bytes:
    return f"HTTP/1.1 {code} Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n".encode(
        "ascii"
    )


# A. IPv4 literal forms
_IPV4_MATRIX = [
    pytest.param("http://127.0.0.1/", BlockedAddressError, None, id="loopback"),
    pytest.param("http://127.0.0.2/", BlockedAddressError, None, id="loopback-other"),
    pytest.param("http://0.0.0.0/", BlockedAddressError, None, id="unspecified"),
    pytest.param("http://0/", BlockedAddressError, None, id="zero"),
    pytest.param("http://10.0.0.1/", BlockedAddressError, None, id="rfc1918-10"),
    pytest.param("http://172.16.0.1/", BlockedAddressError, None, id="rfc1918-172"),
    pytest.param("http://192.168.1.1/", BlockedAddressError, None, id="rfc1918-192"),
    pytest.param("http://100.64.0.1/", BlockedAddressError, None, id="cgnat"),
    pytest.param(
        "http://169.254.169.254/latest/meta-data/",
        BlockedAddressError,
        "cloud metadata endpoint",
        id="metadata",
    ),
    pytest.param(
        "http://169.254.0.23/",
        BlockedAddressError,
        "cloud metadata endpoint",
        id="metadata-tencent",
    ),
    pytest.param(
        "http://169.254.169.123/",
        BlockedAddressError,
        "cloud metadata endpoint",
        id="metadata-aws-time",
    ),
    pytest.param(
        "http://168.63.129.16/",
        BlockedAddressError,
        "cloud metadata endpoint",
        id="azure-wireserver",
    ),
    pytest.param(
        "http://100.100.100.200/",
        BlockedAddressError,
        "cloud metadata endpoint",
        id="alibaba",
    ),
    pytest.param("http://255.255.255.255/", BlockedAddressError, None, id="broadcast"),
    pytest.param("http://224.0.0.1/", BlockedAddressError, None, id="multicast"),
    pytest.param("http://198.18.0.1/", BlockedAddressError, None, id="benchmark"),
    pytest.param("http://2130706433/", BlockedAddressError, None, id="decimal"),
    pytest.param("http://0x7f000001/", BlockedAddressError, None, id="hex"),
    pytest.param("http://0x7f.1/", BlockedAddressError, None, id="hex-short"),
    pytest.param("http://017700000001/", BlockedAddressError, None, id="octal"),
    pytest.param("http://0177.0.0.1/", httpx.InvalidURL, None, id="octal-dotted"),
    pytest.param("http://127.1/", BlockedAddressError, None, id="short-2"),
    pytest.param("http://127.0.1/", BlockedAddressError, None, id="short-3"),
    pytest.param("http://0x7f.0x0.0x0.0x1/", BlockedAddressError, None, id="hex-dotted"),
    pytest.param("http://127.0.0.1./", BlockedAddressError, None, id="trailing-dot"),
    pytest.param("http://127.000.000.001/", httpx.InvalidURL, None, id="zero-padded"),
    pytest.param("http://0251.0376.0251.0376/", httpx.InvalidURL, None, id="octal-metadata"),
    pytest.param(
        "http://2852039166/",
        BlockedAddressError,
        "cloud metadata endpoint",
        id="decimal-metadata",
    ),
    pytest.param(
        "http://0xa9fea9fe/",
        BlockedAddressError,
        "cloud metadata endpoint",
        id="hex-metadata",
    ),
    pytest.param("http://4294967296/", BlockedHostError, None, id="overflow"),
    pytest.param("http://0x100000000/", BlockedHostError, None, id="hex-overflow"),
    pytest.param("http://1.2.3.4.5/", BlockedHostError, None, id="five-parts"),
    pytest.param("http://%31%32%37.0.0.1/", BlockedHostError, None, id="percent-encoded"),
    pytest.param(
        "http://127\u30020\u30020\u30021/",
        BlockedAddressError,
        None,
        id="ideographic-dots",
    ),
    pytest.param("http://evil.com@127.0.0.1/", BlockedAddressError, None, id="userinfo"),
    pytest.param(
        r"http://evil.example\@127.0.0.1/",
        BlockedAddressError,
        None,
        id="userinfo-backslash",
    ),
]


@pytest.mark.parametrize(("url", "expected_exc", "reason_substr"), _IPV4_MATRIX)
def test_ipv4_literal_forms_blocked(
    mode: str,
    url: str,
    expected_exc: type[Exception] | tuple[type[Exception], ...],
    reason_substr: str | None,
) -> None:
    """FR-01 / FR-04 / T1 / T3"""
    inner = _recording_inner(mode)
    with pytest.raises(expected_exc) as exc_info:
        run(mode, Policy(), "GET", url, inner=inner)
    assert inner.dials == []
    if reason_substr is not None and isinstance(exc_info.value, BlockedAddressError):
        assert reason_substr in exc_info.value.reason


# B. IPv6 literal forms
_IPV6_MATRIX = [
    pytest.param("http://[::1]/", None, id="loopback"),
    pytest.param("http://[::]/", None, id="unspecified"),
    pytest.param("http://[0:0:0:0:0:0:0:1]/", None, id="loopback-expanded"),
    pytest.param("http://[fe80::1]/", None, id="link-local"),
    pytest.param("http://[fe80::1%25eth0]/", None, id="link-local-zone"),
    pytest.param("http://[fc00::1]/", None, id="ula-fc00"),
    pytest.param("http://[fd00::1]/", None, id="ula-fd00"),
    pytest.param("http://[fd00:ec2::254]/", "cloud metadata endpoint", id="metadata-aws"),
    pytest.param("http://[fd20:ce::254]/", "cloud metadata endpoint", id="metadata-oracle"),
    pytest.param("http://[ff02::1]/", None, id="multicast"),
    pytest.param("http://[100::1]/", None, id="discard"),
    pytest.param("http://[100:0:0:1::1]/", "dummy prefix", id="dummy-rfc9780"),
    pytest.param("http://[2001:db8::1]/", None, id="documentation"),
    pytest.param("http://[fec0::1]/", None, id="site-local"),
    pytest.param("http://[5f00::1]/", None, id="srv6"),
    pytest.param("http://[3fff::1]/", None, id="doc-3fff"),
    pytest.param("http://user:pw@[::1]/", None, id="userinfo"),
]


@pytest.mark.parametrize(("url", "reason_substr"), _IPV6_MATRIX)
def test_ipv6_literal_forms_blocked(
    mode: str,
    url: str,
    reason_substr: str | None,
) -> None:
    """FR-01 / FR-02 / T1 / T4"""
    inner = _recording_inner(mode)
    with pytest.raises(BlockedAddressError) as exc_info:
        run(mode, Policy(), "GET", url, inner=inner)
    assert inner.dials == []
    if reason_substr is not None:
        assert reason_substr in exc_info.value.reason


# C. IPv4-mapped, compatible and SIIT
_MAPPED_MATRIX = [
    pytest.param("http://[::ffff:127.0.0.1]/", None, id="mapped-dotted"),
    pytest.param("http://[::ffff:7f00:1]/", None, id="mapped-hex"),
    pytest.param("http://[0:0:0:0:0:ffff:127.0.0.1]/", None, id="mapped-expanded"),
    pytest.param("http://[::ffff:169.254.169.254]/", "cloud metadata endpoint", id="mapped-meta"),
    pytest.param("http://[::ffff:10.0.0.1]/", None, id="mapped-rfc1918"),
    pytest.param("http://[::127.0.0.1]/", None, id="compat-loopback"),
    pytest.param("http://[::ffff:0:127.0.0.1]/", None, id="siit-loopback"),
]


@pytest.mark.parametrize(("url", "reason_substr"), _MAPPED_MATRIX)
def test_mapped_forms_blocked(
    mode: str,
    url: str,
    reason_substr: str | None,
) -> None:
    """FR-02 / T4"""
    inner = _recording_inner(mode)
    with pytest.raises(BlockedAddressError) as exc_info:
        run(mode, Policy(), "GET", url, inner=inner)
    assert inner.dials == []
    if reason_substr is not None:
        assert reason_substr in exc_info.value.reason


# D. Transition addresses under default policy
_TRANSITION_MATRIX = [
    pytest.param("http://[64:ff9b::7f00:1]/", id="nat64-loopback"),
    pytest.param("http://[64:ff9b::a9fe:a9fe]/", id="nat64-metadata"),
    pytest.param("http://[64:ff9b::a00:1]/", id="nat64-rfc1918"),
    pytest.param("http://[64:ff9b::808:808]/", id="nat64-public-inner"),
    pytest.param("http://[64:ff9b:1:7f00:0:100::]/", id="nat64-local-loopback"),
    pytest.param("http://[2002:7f00:1::]/", id="6to4-loopback"),
    pytest.param("http://[2002:a9fe:a9fe::]/", id="6to4-metadata"),
    pytest.param("http://[2001:0:808:808:0:0:80ff:fffe]/", id="teredo-client-loopback"),
    pytest.param("http://[2001:0:7f00:1::]/", id="teredo-server-loopback"),
]


@pytest.mark.parametrize("url", _TRANSITION_MATRIX)
def test_transition_addresses_blocked_by_default(mode: str, url: str) -> None:
    """FR-02 / T5"""
    inner = _recording_inner(mode)
    with pytest.raises(BlockedAddressError):
        run(mode, Policy(), "GET", url, inner=inner)
    assert inner.dials == []


# E. Transition addresses with prefix allowed (M2)
_TRANSITION_ALLOW_POLICY = Policy(
    allow_networks=["64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"]
)


@pytest.mark.parametrize(
    "url",
    [
        pytest.param("http://[64:ff9b::a9fe:a9fe]/", id="nat64-metadata"),
        pytest.param("http://[64:ff9b::7f00:1]/", id="nat64-loopback"),
        pytest.param("http://[64:ff9b::a00:1]/", id="nat64-rfc1918"),
        pytest.param("http://[64:ff9b:1:7f00:0:100::]/", id="nat64-local-loopback"),
        pytest.param("http://[2002:a9fe:a9fe::]/", id="6to4-metadata"),
        pytest.param("http://[2002:7f00:1::]/", id="6to4-loopback"),
        pytest.param("http://[2001:0:808:808:0:0:80ff:fffe]/", id="teredo-client-loopback"),
        pytest.param("http://[2001:0:7f00:1::]/", id="teredo-server-loopback"),
    ],
)
def test_transition_addresses_with_prefix_allowed(mode: str, url: str) -> None:
    """FR-16 / M2 / T5"""
    inner = _recording_inner(mode)
    with pytest.raises(BlockedAddressError) as exc_info:
        run(mode, _TRANSITION_ALLOW_POLICY, "GET", url, inner=inner)
    assert inner.dials == []
    assert exc_info.value.reason.startswith("embeds ")


@pytest.mark.parametrize(
    ("url", "expected_ip"),
    [
        pytest.param("http://[64:ff9b::808:808]/", "64:ff9b::808:808", id="nat64"),
        pytest.param("http://[2002:808:808::]/", "2002:808:808::", id="6to4"),
    ],
)
def test_transition_public_inner_allowed_when_prefix_allowed(
    mode: str, url: str, expected_ip: str
) -> None:
    """FR-16 / M2"""
    inner = _scripted_inner(mode, {(expected_ip, 80): _OK_RESPONSE})
    resp = run(mode, _TRANSITION_ALLOW_POLICY, "GET", url, inner=inner)
    assert resp.status_code == 200
    assert resp.content == b"ok"
    assert len(inner.dials) == 1
    assert inner.dials[0][0] == expected_ip


# F. Names that resolve to bad answers
@pytest.mark.parametrize(
    ("answers", "expected_exc", "reason_substr"),
    [
        pytest.param(["10.0.0.1"], BlockedAddressError, None, id="private"),
        pytest.param(["127.0.0.1"], BlockedAddressError, None, id="loopback-name"),
        pytest.param(["93.184.216.34", "127.0.0.1"], BlockedAddressError, None, id="split"),
        pytest.param(["2606:4700::1", "::1"], BlockedAddressError, None, id="split-v6"),
        pytest.param(["::ffff:127.0.0.1"], BlockedAddressError, None, id="mapped"),
        pytest.param(["64:ff9b::a9fe:a9fe"], BlockedAddressError, None, id="nat64-metadata"),
        pytest.param(["fe80::1%eth0"], BlockedAddressError, None, id="zone"),
        pytest.param(["not-an-ip"], BlockedAddressError, "unparseable", id="garbage"),
        pytest.param([], httpx.ConnectError, None, id="empty"),
    ],
)
def test_resolved_answers_blocked(
    mode: str,
    answers: list[str],
    expected_exc: type[Exception],
    reason_substr: str | None,
) -> None:
    """FR-05 / T6 / T8"""
    inner = _recording_inner(mode)
    resolver = _resolver_for(mode, {"victim.test": answers})
    with pytest.raises(expected_exc) as exc_info:
        run(mode, Policy(), "GET", "http://victim.test/", resolver=resolver, inner=inner)
    assert inner.dials == []
    assert resolver.calls == Counter({"victim.test": 1})
    if reason_substr is not None and isinstance(exc_info.value, BlockedAddressError):
        assert reason_substr in exc_info.value.reason


# G. Hostnames
@pytest.mark.parametrize(
    "host",
    [
        pytest.param("metadata.google.internal", id="gcp"),
        pytest.param("METADATA.GOOGLE.INTERNAL.", id="gcp-upper-dot"),
        pytest.param("metadata.goog", id="gcp-short"),
        pytest.param("metadata", id="metadata"),
        pytest.param("instance-data.ec2.internal", id="ec2-instance-data"),
        pytest.param("metadata.azure.internal", id="azure"),
        pytest.param("metadata.tencentyun.com", id="tencent"),
    ],
)
def test_hostnames_blocked(mode: str, host: str) -> None:
    """FR-03 / T2"""
    inner = _recording_inner(mode)
    resolver = _resolver_for(mode, {})
    with pytest.raises(BlockedHostError):
        run(mode, Policy(), "GET", f"http://{host}/", resolver=resolver, inner=inner)
    assert inner.dials == []
    assert resolver.calls == Counter()


def test_localhost_blocked_via_resolution(mode: str) -> None:
    """FR-05 / T6"""
    inner = _recording_inner(mode)
    resolver = _resolver_for(mode, {"localhost": ["127.0.0.1"]})
    with pytest.raises(BlockedAddressError):
        run(mode, Policy(), "GET", "http://localhost/", resolver=resolver, inner=inner)
    assert inner.dials == []
    assert resolver.calls == Counter({"localhost": 1})


# H. IDNA host lists (M1)
@pytest.mark.parametrize(
    ("policy", "url", "should_allow"),
    [
        pytest.param(
            Policy(blocked_hosts=["xn--bcher-kva.example"]),
            "http://b\u00fccher.example/",
            False,
            id="blocked-puny-vs-unicode",
        ),
        pytest.param(
            Policy(blocked_hosts=["b\u00fccher.example"]),
            "http://xn--bcher-kva.example/",
            False,
            id="blocked-unicode-vs-puny",
        ),
        pytest.param(
            Policy(blocked_hosts=["*.b\u00fccher.example"]),
            "http://www.b\u00fccher.example/",
            False,
            id="blocked-wildcard-unicode",
        ),
        pytest.param(
            Policy(blocked_hosts=["*.b\u00fccher.example"]),
            "http://www.xn--bcher-kva.example/",
            False,
            id="blocked-wildcard-puny-url",
        ),
        pytest.param(
            Policy(blocked_hosts=["b\u00fccher.example"]),
            "http://B\u00dcCHER.EXAMPLE./",
            False,
            id="blocked-case-dot",
        ),
        pytest.param(
            Policy(allowed_hosts=["*.b\u00fccher.example"]),
            "http://www.b\u00fccher.example/",
            True,
            id="allowed-wildcard-unicode",
        ),
        pytest.param(
            Policy(allowed_hosts=["*.b\u00fccher.example"]),
            "http://example.com/",
            False,
            id="allowed-other",
        ),
    ],
)
def test_idna_host_list(mode: str, policy: Policy, url: str, should_allow: bool) -> None:
    """FR-15 / M1 / T11"""
    table = {
        "xn--bcher-kva.example": ["93.184.216.34"],
        "www.xn--bcher-kva.example": ["93.184.216.34"],
        "example.com": ["93.184.216.34"],
    }
    if should_allow:
        inner = _scripted_inner(mode, {("93.184.216.34", 80): _OK_RESPONSE})
        resp = run(mode, policy, "GET", url, resolver_table=table, inner=inner)
        assert resp.status_code == 200
        assert len(inner.dials) == 1
    else:
        rec = _recording_inner(mode)
        with pytest.raises(BlockedHostError):
            run(mode, policy, "GET", url, resolver_table=table, inner=rec)
        assert rec.dials == []


# I. Scheme and port
@pytest.mark.parametrize(
    ("url", "expected_exc"),
    [
        pytest.param("file:///etc/passwd", BlockedSchemeError, id="file"),
        pytest.param("gopher://example.com/", BlockedSchemeError, id="gopher"),
        pytest.param("ftp://example.com/", BlockedSchemeError, id="ftp"),
        pytest.param("dict://example.com:11211/", BlockedSchemeError, id="dict"),
        pytest.param("data:text/plain,hi", BlockedSchemeError, id="data"),
        pytest.param("http://example.com:22/", BlockedPortError, id="port-22"),
        pytest.param("http://example.com:6379/", BlockedPortError, id="port-6379"),
        pytest.param("https://example.com:8443/", BlockedPortError, id="port-8443"),
    ],
)
def test_scheme_and_port_blocked(
    mode: str,
    url: str,
    expected_exc: type[Exception] | tuple[type[Exception], ...],
) -> None:
    """FR-07 / T10"""
    inner = _recording_inner(mode)
    with pytest.raises(expected_exc):
        run(mode, Policy(), "GET", url, inner=inner)
    assert inner.dials == []


# J. Redirects
_REDIRECT_TARGETS = [
    pytest.param("http://127.0.0.1/", BlockedAddressError, "http://127.0.0.1/", id="loopback"),
    pytest.param("//127.0.0.2/", BlockedAddressError, "http://127.0.0.2/", id="protocol-relative"),
    pytest.param(
        "http://[::ffff:127.0.0.1]/",
        BlockedAddressError,
        "http://[::ffff:127.0.0.1]/",
        id="mapped",
    ),
    pytest.param("http://2130706433/", BlockedAddressError, "http://2130706433/", id="decimal"),
    pytest.param(
        "http://169.254.169.254/latest/meta-data/",
        BlockedAddressError,
        "http://169.254.169.254/latest/meta-data/",
        id="metadata",
    ),
    pytest.param(
        "http://[64:ff9b::a9fe:a9fe]/",
        BlockedAddressError,
        "http://[64:ff9b::a9fe:a9fe]/",
        id="nat64-metadata",
    ),
    pytest.param(
        "file:///etc/passwd",
        BlockedSchemeError,
        "file://public.test/etc/passwd",
        id="file-scheme",
    ),
    pytest.param(
        "http://public.test:22/", BlockedPortError, "http://public.test:22/", id="bad-port"
    ),
    pytest.param(
        "http://metadata.google.internal/",
        BlockedHostError,
        "http://metadata.google.internal/",
        id="metadata-name",
    ),
    pytest.param(
        "http://rebind.test/", BlockedAddressError, "http://rebind.test/", id="rebind-name"
    ),
]


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
@pytest.mark.parametrize(("location", "expected_exc", "expected_url"), _REDIRECT_TARGETS)
def test_redirect_to_internal_blocked(
    mode: str,
    code: int,
    location: str,
    expected_exc: type[Exception] | tuple[type[Exception], ...],
    expected_url: str,
) -> None:
    """FR-06 / T9"""
    inner = _scripted_inner(mode, {("93.184.216.34", 80): _redirect_payload(code, location)})
    table = {"public.test": ["93.184.216.34"], "rebind.test": ["10.0.0.1"]}
    with pytest.raises(expected_exc) as exc_info:
        run(
            mode,
            Policy(),
            "GET",
            "http://public.test/",
            resolver_table=table,
            inner=inner,
            follow_redirects=True,
        )
    assert len(inner.dials) == 1
    assert inner.dials[0][0] == "93.184.216.34"
    if isinstance(exc_info.value, httpx.RequestError):
        assert str(exc_info.value.request.url) == expected_url


def test_two_hop_chain_to_internal_blocked(mode: str) -> None:
    """FR-06 / T9"""
    inner = _scripted_inner(
        mode,
        {
            ("93.184.216.34", 80): _redirect_payload(302, "http://public2.test/"),
            ("93.184.216.35", 80): _redirect_payload(302, "http://127.0.0.1/"),
        },
    )
    table = {
        "public.test": ["93.184.216.34"],
        "public2.test": ["93.184.216.35"],
    }
    with pytest.raises(BlockedAddressError) as exc_info:
        run(
            mode,
            Policy(),
            "GET",
            "http://public.test/",
            resolver_table=table,
            inner=inner,
            follow_redirects=True,
        )
    assert [d[0] for d in inner.dials] == ["93.184.216.34", "93.184.216.35"]
    assert str(exc_info.value.request.url) == "http://127.0.0.1/"


def test_relative_redirect_stays_on_validated_origin(mode: str) -> None:
    """FR-06 / T9"""
    inner = _scripted_inner(
        mode,
        {
            ("93.184.216.34", 80): _redirect_payload(307, "/next") + _OK_RESPONSE,
        },
    )
    resolver = _resolver_for(mode, {"public.test": ["93.184.216.34"]})
    resp = run(
        mode,
        Policy(),
        "POST",
        "http://public.test/start",
        resolver=resolver,
        inner=inner,
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert resp.content == b"ok"
    assert resp.request.method == "POST"
    assert str(resp.request.url) == "http://public.test/next"
    assert resolver.calls == Counter({"public.test": 1})


def test_redirect_count_capped(mode: str) -> None:
    """FR-06 / ARCHITECTURE 3.1"""
    policy = Policy(max_redirects=3)
    loop_resp = (
        b"HTTP/1.1 302 Redirect\r\n"
        b"Location: /loop\r\n"
        b"Connection: close\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    expected_hops = policy.max_redirects + 1
    inner = _scripted_inner(mode, {("93.184.216.34", 80): [loop_resp] * expected_hops})
    with pytest.raises(httpx.TooManyRedirects):
        run(
            mode,
            policy,
            "GET",
            "http://public.test/loop",
            resolver_table={"public.test": ["93.184.216.34"]},
            inner=inner,
            follow_redirects=True,
        )
    assert len(inner.dials) == expected_hops


def test_compressed_redirect_rejected(mode: str) -> None:
    """FR-18 / SECURITY.md"""
    compressed_redirect = (
        b"HTTP/1.1 302 Found\r\n"
        b"Location: http://public2.test/\r\n"
        b"Content-Encoding: gzip\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    inner = _scripted_inner(mode, {("93.184.216.34", 80): compressed_redirect})
    table = {"public.test": ["93.184.216.34"], "public2.test": ["93.184.216.35"]}
    with pytest.raises(UnsupportedContentEncodingError) as exc_info:
        run(
            mode,
            Policy(),
            "GET",
            "http://public.test/",
            resolver_table=table,
            inner=inner,
            follow_redirects=True,
        )
    assert exc_info.value.encoding == "gzip"
    assert len(inner.dials) == 1
    assert inner.dials[0][0] == "93.184.216.34"


# K. Proxy environment
@pytest.mark.parametrize("env_var", ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"])
def test_proxy_env_ignored(
    mode: str,
    monkeypatch: pytest.MonkeyPatch,
    ca: trustme.CA,
    env_var: str,
) -> None:
    """FR-14 / FR-20 / T15"""
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)

    with http_server() as proxy_srv:
        monkeypatch.setenv(env_var, proxy_srv.url("/"))
        if env_var == "HTTPS_PROXY":
            with tls_server(ca, "pinned.test") as tls_srv:
                ctx = ssl.create_default_context()
                ca.configure_trust(ctx)
                policy = Policy(
                    allow_networks=["127.0.0.0/8"],
                    allowed_ports={tls_srv.port, proxy_srv.port},
                )
                resolver = _resolver_for(mode, {"pinned.test": ["127.0.0.1"]})
                url = f"https://pinned.test:{tls_srv.port}/ok"
                resp = _send_plain_with_safe_kwargs(
                    mode, policy, url, verify=ctx, resolver=resolver
                )
        else:
            with http_server() as target_srv:
                policy = Policy(
                    allow_networks=["127.0.0.0/8"],
                    allowed_ports={target_srv.port, proxy_srv.port},
                )
                resp = _send_plain_with_safe_kwargs(mode, policy, target_srv.url("/ok"))

        assert resp.status_code == 200
        assert resp.content == b"ok"
        assert proxy_srv.requests == []


def _send_plain_with_safe_kwargs(
    mode: str,
    policy: Policy,
    url: str,
    **transport_kwargs: Any,
) -> httpx.Response:
    kwargs = safe_client_kwargs(policy)
    if mode == "sync":
        with httpx.Client(transport=SafeTransport(policy, **transport_kwargs), **kwargs) as client:
            return client.get(url)

    async def _run() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=SafeAsyncTransport(policy, **transport_kwargs), **kwargs
        ) as client:
            return await client.get(url)

    return anyio.run(_run, backend=mode)
