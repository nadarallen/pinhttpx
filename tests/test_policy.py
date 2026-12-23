from __future__ import annotations

from dataclasses import FrozenInstanceError
from ipaddress import IPv4Address, IPv4Network, IPv6Network
from typing import Any

import httpx
import pytest

from pinhttpx import Policy
from pinhttpx._hosts import normalize_host
from pinhttpx._ip import parse_ip_literal

_FULLWIDTH_LOOPBACK = "\uff11\uff12\uff17.\uff10.\uff10.\uff11"
_IDEOGRAPHIC_LOOPBACK = "127\u30020\u30020\u30021"


def test_defaults() -> None:
    """ARCHITECTURE 3.1 / FR-13"""
    p = Policy()
    assert p.allowed_schemes == frozenset({"http", "https"})
    assert p.allowed_ports == frozenset({80, 443})
    assert p.allowed_hosts == ()
    assert p.blocked_hosts == ()
    assert p.allow_networks == ()
    assert p.block_networks == ()
    assert p.max_response_bytes == 10 * 1024 * 1024
    assert p.max_redirects == 5
    assert p.total_timeout == 30.0
    assert p.reject_content_encoding is True
    assert p.allow_unsafe_extensions is False


def test_frozen() -> None:
    """FR-13"""
    p = Policy()
    with pytest.raises(FrozenInstanceError):
        p.max_redirects = 10  # type: ignore[misc]


def test_hashable_and_equal() -> None:
    """FR-13"""
    p1 = Policy(
        allowed_schemes=["HTTP", "https"],
        allowed_ports=[443, 80],
        allowed_hosts=["*.BÜCHER.example"],
        allow_networks=["10.0.0.1/8"],
    )
    p2 = Policy(
        allowed_schemes=("https", "http"),
        allowed_ports=(80, 443),
        allowed_hosts=("*.xn--bcher-kva.example",),
        allow_networks=(IPv4Network("10.0.0.0/8"),),
    )
    assert p1 == p2
    assert hash(p1) == hash(p2)
    assert len({p1, p2}) == 1


def test_iterables_are_normalised() -> None:
    """FR-13 / FR-08"""
    p = Policy(
        allowed_schemes=["HTTP", " HTTPS "],
        allowed_ports=[8080, 8443],
        allowed_hosts=["Example.COM."],
        blocked_hosts=["*.BÜCHER.example."],
        allow_networks=["10.0.0.1/8"],
        block_networks=["fd00:1234::1/32"],
    )
    assert p.allowed_schemes == frozenset({"http", "https"})
    assert p.allowed_ports == frozenset({8080, 8443})
    assert p.allowed_hosts == ("example.com",)
    assert p.blocked_hosts == ("*.xn--bcher-kva.example",)
    assert p.allow_networks == (IPv4Network("10.0.0.0/8"),)
    assert p.block_networks == (IPv6Network("fd00:1234::/32"),)


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        pytest.param({"allowed_schemes": []}, "allowed_schemes", id="empty-schemes"),
        pytest.param({"allowed_schemes": "http"}, "allowed_schemes", id="str-schemes"),
        pytest.param({"allowed_schemes": ["http:"]}, "allowed_schemes", id="scheme-with-colon"),
        pytest.param({"allowed_schemes": ["ht tp"]}, "allowed_schemes", id="scheme-with-space"),
        pytest.param({"allowed_ports": [0]}, "allowed_ports", id="port-zero"),
        pytest.param({"allowed_ports": [65536]}, "allowed_ports", id="port-too-high"),
        pytest.param({"allowed_ports": [True]}, "allowed_ports", id="port-bool"),
        pytest.param({"max_response_bytes": 0}, "max_response_bytes", id="max-response-bytes-zero"),
        pytest.param(
            {"max_response_bytes": True}, "max_response_bytes", id="max-response-bytes-bool"
        ),
        pytest.param({"max_redirects": -1}, "max_redirects", id="max-redirects-negative"),
        pytest.param({"max_redirects": True}, "max_redirects", id="max-redirects-bool"),
        pytest.param({"total_timeout": 0}, "total_timeout", id="total-timeout-zero"),
        pytest.param({"total_timeout": -1}, "total_timeout", id="total-timeout-negative"),
        pytest.param({"total_timeout": float("nan")}, "total_timeout", id="total-timeout-nan"),
        pytest.param({"total_timeout": float("inf")}, "total_timeout", id="total-timeout-inf"),
        pytest.param({"total_timeout": True}, "total_timeout", id="total-timeout-bool"),
        pytest.param({"total_timeout": 10**400}, "total_timeout", id="total-timeout-overflow"),
        pytest.param({"allow_networks": ["nope"]}, "allow_networks", id="bad-allow-cidr"),
        pytest.param({"block_networks": ["nope"]}, "block_networks", id="bad-block-cidr"),
        pytest.param({"blocked_hosts": ["*"]}, "blocked_hosts", id="bad-blocked-pattern"),
        pytest.param({"allowed_hosts": ["*."]}, "allowed_hosts", id="bad-allowed-pattern"),
    ],
)
def test_invalid_values_rejected(kwargs: dict[str, Any], match: str) -> None:
    """FR-13"""
    with pytest.raises(ValueError, match=match):
        Policy(**kwargs)


@pytest.mark.parametrize(
    "host",
    [
        pytest.param("metadata.google.internal", id="gcp-internal"),
        pytest.param("METADATA.GOOGLE.INTERNAL.", id="gcp-upper-dot"),
        pytest.param("metadata.goog", id="gcp-short"),
    ],
)
def test_host_denial_metadata(host: str) -> None:
    """FR-03 / T2"""
    assert Policy().host_denial(host) == "cloud metadata hostname"


@pytest.mark.parametrize(
    ("host", "ip"),
    [
        pytest.param("metadata.google.internal", "169.254.169.254", id="gcp-internal"),
        pytest.param("metadata.goog", "169.254.169.254", id="gcp-short"),
        pytest.param("metadata", "169.254.169.254", id="metadata"),
        pytest.param("instance-data.ec2.internal", "fd00:ec2::254", id="ec2"),
        pytest.param("metadata.azure.internal", "168.63.129.16", id="azure"),
        pytest.param("metadata.tencentyun.com", "169.254.0.23", id="tencent"),
    ],
)
def test_metadata_cannot_be_unlocked(host: str, ip: str) -> None:
    """FR-03 / T2"""
    policy = Policy(
        allowed_hosts=[host, f"*.{host}"],
        allow_networks=["0.0.0.0/0", "::/0"],
    )
    assert policy.host_denial(host) == "cloud metadata hostname"
    assert policy.address_denial(ip) == "cloud metadata endpoint"


@pytest.mark.parametrize(
    ("pattern", "url"),
    [
        pytest.param(
            "xn--bcher-kva.example",
            "http://bücher.example/",
            id="punycode-pattern-unicode-url",
        ),
        pytest.param(
            "*.bücher.example",
            "http://www.bücher.example/",
            id="unicode-wildcard-mixed-url",
        ),
        pytest.param(
            "bücher.example",
            "http://xn--bcher-kva.example/",
            id="unicode-pattern-punycode-url",
        ),
        pytest.param(
            "bücher.example",
            "http://BÜCHER.EXAMPLE./",
            id="upper-trailing-dot",
        ),
    ],
)
def test_blocked_hosts_match_regardless_of_idna_spelling(pattern: str, url: str) -> None:
    """FR-15 / M1 / T11"""
    raw_host = httpx.URL(url).raw_host.decode("ascii")
    policy = Policy(blocked_hosts=[pattern])
    assert policy.host_denial(raw_host) == "host is in blocked_hosts"


def test_allowed_hosts_unicode_pattern_allows_punycode_request() -> None:
    """FR-15 / M1"""
    raw_host = httpx.URL("http://www.bücher.example/").raw_host.decode("ascii")
    policy = Policy(allowed_hosts=["*.bücher.example"])
    assert policy.host_denial(raw_host) is None


def test_allowed_hosts_denies_others() -> None:
    """FR-08"""
    policy = Policy(allowed_hosts=["example.com"])
    assert policy.host_denial("other.com") == "host is not in allowed_hosts"


def test_blocked_wins_over_allowed() -> None:
    """FR-08"""
    policy = Policy(allowed_hosts=["example.com"], blocked_hosts=["example.com"])
    assert policy.host_denial("example.com") == "host is in blocked_hosts"


def test_empty_host_denied() -> None:
    """ARCHITECTURE 4.1"""
    assert Policy().host_denial("") == "empty host"


def test_invalid_idna_host_denied() -> None:
    """FR-15"""
    assert Policy().host_denial("xn--a.example") == "invalid IDNA host"


def test_address_denial_delegates() -> None:
    """FR-08"""
    assert Policy().address_denial("10.0.0.1") is not None
    assert Policy(allow_networks=["10.0.0.0/8"]).address_denial("10.0.0.1") is None


@pytest.mark.parametrize(
    ("scheme", "port", "expected"),
    [
        pytest.param("http", None, 80, id="http-default"),
        pytest.param("https", None, 443, id="https-default"),
        pytest.param("HTTP", None, 80, id="http-upper-default"),
        pytest.param("ftp", None, 0, id="unknown-scheme-default"),
        pytest.param("http", 8080, 8080, id="explicit-http"),
        pytest.param("https", 8443, 8443, id="explicit-https"),
    ],
)
def test_effective_port(scheme: str, port: int | None, expected: int) -> None:
    """FR-07 / ARCHITECTURE 3.1"""
    assert Policy().effective_port(scheme, port) == expected


@pytest.mark.parametrize(
    "raw_host",
    [
        pytest.param(_FULLWIDTH_LOOPBACK, id="fullwidth-digits"),
        pytest.param(_IDEOGRAPHIC_LOOPBACK, id="ideographic-dots"),
    ],
)
def test_fullwidth_digit_host_is_treated_as_ip(raw_host: str) -> None:
    """FR-04 / FR-15 / S4"""
    normalized = normalize_host(raw_host)
    assert normalized == "127.0.0.1"
    parsed = parse_ip_literal(normalized)
    assert parsed == IPv4Address("127.0.0.1")
    assert Policy().address_denial(parsed) == "loopback"
    assert Policy(blocked_hosts=["127.0.0.1"]).host_denial(raw_host) == "host is in blocked_hosts"
    assert Policy(allowed_hosts=["example.com"]).host_denial(raw_host) == (
        "host is not in allowed_hosts"
    )


@pytest.mark.parametrize(
    "url",
    [
        pytest.param("http://0x7f.1/", id="hex-two-part"),
        pytest.param("http://2130706433/", id="decimal-int"),
        pytest.param("http://127.1/", id="two-part"),
        pytest.param("http://[0:0::1]/", id="ipv6-uncompressed"),
        pytest.param("http://[::ffff:127.0.0.1]/", id="ipv4-mapped"),
    ],
)
def test_blocked_hosts_ip_literal_matches_all_spellings(url: str) -> None:
    """FR-04 / FR-08 / M1"""
    p = Policy(blocked_hosts=["127.0.0.1", "::1"])
    host = httpx.URL(url).raw_host.decode("ascii")
    assert p.host_denial(host) == "host is in blocked_hosts"


@pytest.mark.parametrize(
    ("pattern", "host"),
    [
        pytest.param("[::1]", "::1", id="bracketed-pattern-unbracketed-host"),
        pytest.param("[::1]", "0:0::1", id="bracketed-pattern-uncompressed-host"),
        pytest.param("[fe80::1%eth0]", "fe80::1", id="zoned-pattern-unzoned-host"),
        pytest.param("fe80::1", "fe80::1%eth0", id="unzoned-pattern-zoned-host"),
    ],
)
def test_blocked_hosts_bracketed_and_zoned_ipv6_matches(pattern: str, host: str) -> None:
    """FR-04 / FR-08 / M1"""
    assert Policy(blocked_hosts=[pattern]).host_denial(host) == "host is in blocked_hosts"


def test_allowed_hosts_ip_literal_matches_all_spellings() -> None:
    """FR-04 / FR-08 / M1"""
    assert Policy(allowed_hosts=["127.0.0.1"]).host_denial("127.1") is None
    assert Policy(allowed_hosts=["[::1]"]).host_denial("0:0::1") is None


@pytest.mark.parametrize(
    "host",
    [
        pytest.param("metad%61ta.google.internal", id="percent-in-metadata-name"),
        pytest.param("127.0.0.1%eth0", id="percent-in-ipv4"),
        pytest.param("1.2.3.4.5", id="malformed-numeric-five-parts"),
        pytest.param("256.1.1.1", id="malformed-numeric-overflow"),
    ],
)
def test_host_denial_rejects_percent_and_malformed_numeric(host: str) -> None:
    """FR-04 / FR-15 / M1 / m2"""
    assert Policy().host_denial(host) == "invalid IDNA host"
