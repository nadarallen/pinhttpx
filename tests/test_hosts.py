from __future__ import annotations

import idna
import pytest

from pinhttpx._hosts import (
    METADATA_HOSTNAMES,
    host_matches,
    normalize_host,
    normalize_pattern,
)
from pinhttpx._ip import parse_ip_literal

_FULLWIDTH_EXAMPLE = "\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com"
_FULLWIDTH_LOOPBACK = "\uff11\uff12\uff17.\uff10.\uff10.\uff11"
_FULLWIDTH_IPV6_LOOPBACK = "\uff3b\uff1a\uff1a\uff11\uff3d"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        pytest.param("Example.COM.", "example.com", id="upper-trailing-dot"),
        pytest.param(" example.com ", "example.com", id="leading-trailing-space"),
        pytest.param("", "", id="empty"),
        pytest.param("  ", "", id="whitespace-only"),
        pytest.param(".", "", id="single-dot"),
    ],
)
def test_normalize_host_basic(raw: str, expected: str) -> None:
    """FR-15 / T11"""
    assert normalize_host(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        pytest.param("bücher.example", "xn--bcher-kva.example", id="unicode-lower"),
        pytest.param("BÜCHER.example.", "xn--bcher-kva.example", id="unicode-upper-dot"),
        pytest.param("xn--bcher-kva.example", "xn--bcher-kva.example", id="punycode-lower"),
        pytest.param("XN--BCHER-KVA.EXAMPLE", "xn--bcher-kva.example", id="punycode-upper"),
        pytest.param("www.bücher.example", "www.xn--bcher-kva.example", id="unicode-subdomain"),
    ],
)
def test_normalize_host_idna_equivalence(raw: str, expected: str) -> None:
    """FR-15 / M1 / T11"""
    assert normalize_host(raw) == expected


def test_normalize_host_uts46_mapping() -> None:
    """FR-15 / T11"""
    assert normalize_host(_FULLWIDTH_EXAMPLE) == "example.com"
    expected_strasse = idna.encode("straße.de", uts46=True).decode("ascii")
    assert normalize_host("straße.de") == expected_strasse


def test_invalid_idna_host_raises() -> None:
    """FR-15"""
    with pytest.raises(ValueError, match="Invalid IDNA host"):
        normalize_host("xn--a.example")


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        pytest.param("*.bücher.example", "*.xn--bcher-kva.example", id="unicode-wildcard"),
        pytest.param("*.EXAMPLE.com.", "*.example.com", id="upper-trailing-dot-wildcard"),
    ],
)
def test_normalize_pattern_wildcard(pattern: str, expected: str) -> None:
    """FR-08 / FR-15"""
    assert normalize_pattern(pattern) == expected


@pytest.mark.parametrize(
    ("pattern", "match"),
    [
        pytest.param("*", "Wildcard", id="bare-star"),
        pytest.param("*.", "Invalid wildcard", id="star-dot"),
        pytest.param("a.*.b", "Wildcard", id="middle-star"),
        pytest.param("**.a", "Wildcard", id="double-star"),
        pytest.param("", "empty", id="empty"),
        pytest.param("a..b", "Empty label", id="empty-label"),
        pytest.param(".a", "Empty label", id="leading-dot"),
        pytest.param("*foo.example", "Wildcard", id="star-prefix-without-dot"),
        pytest.param("*..example", "Empty label", id="star-double-dot"),
    ],
)
def test_normalize_pattern_rejects(pattern: str, match: str) -> None:
    """FR-08 / FR-13"""
    with pytest.raises(ValueError, match=match):
        normalize_pattern(pattern)


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        pytest.param("www.bücher.example", True, id="unicode-subdomain"),
        pytest.param("www.xn--bcher-kva.example", True, id="punycode-subdomain"),
        pytest.param("xn--bcher-kva.example", False, id="apex-punycode"),
        pytest.param("bücher.example", False, id="apex-unicode"),
    ],
)
def test_pattern_matches_all_spellings(host: str, expected: bool) -> None:
    """FR-15 / M1 / T11"""
    pattern = normalize_pattern("*.bücher.example")
    assert host_matches(normalize_host(host), (pattern,)) is expected


def test_wildcard_matches_deep_subdomain() -> None:
    """FR-08"""
    pattern = normalize_pattern("*.example.com")
    assert host_matches(normalize_host("a.b.example.com"), (pattern,))


@pytest.mark.parametrize(
    "host",
    [
        pytest.param("evilexample.com", id="concatenated-prefix"),
        pytest.param("example.com.evil.net", id="suffix-after-match"),
    ],
)
def test_wildcard_does_not_match_suffix_trick(host: str) -> None:
    """FR-08"""
    pattern = normalize_pattern("*.example.com")
    assert not host_matches(normalize_host(host), (pattern,))


def test_metadata_hostnames_normalised() -> None:
    """FR-03 / T2"""
    for entry in METADATA_HOSTNAMES:
        assert entry == normalize_host(entry)
    assert normalize_host("METADATA.GOOGLE.INTERNAL.") in METADATA_HOSTNAMES


def test_ip_literal_passthrough() -> None:
    """FR-04"""
    assert normalize_host("127.0.0.1") == "127.0.0.1"
    assert normalize_host("[::1]") == "::1"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        pytest.param(_FULLWIDTH_LOOPBACK, "127.0.0.1", id="fullwidth-ipv4"),
        pytest.param("127\u30020\u30020\u30021", "127.0.0.1", id="ideographic-dots"),
        pytest.param(_FULLWIDTH_IPV6_LOOPBACK, "::1", id="fullwidth-ipv6"),
    ],
)
def test_normalize_host_maps_non_ascii_ip_literals(raw: str, expected: str) -> None:
    """FR-04 / FR-15"""
    mapped = normalize_host(raw)
    assert mapped == expected
    assert parse_ip_literal(mapped) is not None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        pytest.param("0x7f.1", "127.0.0.1", id="ipv4-hex-two-part"),
        pytest.param("2130706433", "127.0.0.1", id="ipv4-decimal-int"),
        pytest.param("127.1", "127.0.0.1", id="ipv4-two-part"),
        pytest.param("0177.0.0.1", "127.0.0.1", id="ipv4-octal"),
        pytest.param("127.0.0.1.", "127.0.0.1", id="ipv4-trailing-dot"),
        pytest.param("\uff10\uff58\uff17\uff46.\uff11", "127.0.0.1", id="ipv4-fullwidth-hex"),
        pytest.param("0:0::1", "::1", id="ipv6-uncompressed"),
        pytest.param("[0:0::1]", "::1", id="ipv6-bracketed-uncompressed"),
        pytest.param("[::ffff:127.0.0.1]", "127.0.0.1", id="ipv4-mapped-bracketed"),
        pytest.param("::FFFF:127.0.0.1", "127.0.0.1", id="ipv4-mapped-upper"),
        pytest.param("::ffff:7f00:1", "127.0.0.1", id="ipv4-mapped-hex"),
        pytest.param("fe80::1%eth0", "fe80::1", id="ipv6-zone-unbracketed"),
        pytest.param("[fe80::1%eth0]", "fe80::1", id="ipv6-zone-bracketed"),
        pytest.param("[FE80:0:0::1%ETH0]", "fe80::1", id="ipv6-zone-upper"),
        pytest.param("fe80::1%25eth0", "fe80::1", id="ipv6-zone-percent25"),
    ],
)
def test_normalize_host_canonicalises_ip_literals(raw: str, expected: str) -> None:
    """FR-04 / FR-15 / M1"""
    assert normalize_host(raw) == expected


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        pytest.param("1.2.3.4.5", "Too many parts", id="too-many-parts"),
        pytest.param("256.1.1.1", "octet out of range", id="octet-overflow"),
        pytest.param("08.1.1.1", "Invalid octal", id="invalid-octal"),
        pytest.param("0x", "Empty hexadecimal", id="bare-0x"),
        pytest.param("4294967296", "trailing part out of range", id="uint32-overflow"),
        pytest.param("fe80::1%", "Invalid zone ID", id="empty-zone"),
        pytest.param("[fe80::1%]", "Invalid zone ID", id="bracketed-empty-zone"),
        pytest.param("fe80::1%a%b", "Invalid zone ID", id="double-zone-percent"),
        pytest.param("fe80::1%eth 0", "Invalid whitespace", id="space-in-zone"),
        pytest.param("[::1].", "Malformed bracketed", id="bracketed-trailing-dot"),
        pytest.param("metad%61ta.google.internal", "Percent sign", id="percent-in-dns-name"),
        pytest.param("127.0.0.1%eth0", "Percent sign", id="percent-in-ipv4"),
        pytest.param("example.com%20", "Percent sign", id="percent-encoded-space"),
    ],
)
def test_normalize_host_rejects_malformed_ip_and_percent(raw: str, match: str) -> None:
    """FR-04 / FR-15 / M1 / m2"""
    with pytest.raises(ValueError, match=match):
        normalize_host(raw)


@pytest.mark.parametrize(
    ("pattern", "match"),
    [
        pytest.param("*.127.0.0.1", "Invalid wildcard", id="dotted-ipv4"),
        pytest.param("*.1", "Invalid wildcard", id="single-integer"),
        pytest.param("*.0x7f.1", "Invalid wildcard", id="hex-ipv4"),
        pytest.param("*.2130706433", "Invalid wildcard", id="decimal-int-ipv4"),
        pytest.param("*.1.2.3.4.5", "Too many parts", id="malformed-numeric"),
        pytest.param("*.[::1]", "Invalid wildcard", id="bracketed-ipv6"),
        pytest.param("*.fe80::1", "Invalid wildcard", id="unbracketed-ipv6"),
    ],
)
def test_normalize_pattern_rejects_numeric_and_ip_wildcards(pattern: str, match: str) -> None:
    """FR-08 / M1"""
    with pytest.raises(ValueError, match=match):
        normalize_pattern(pattern)


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        pytest.param("[::1]", "::1", id="bracketed-ipv6"),
        pytest.param("[::ffff:127.0.0.1]", "127.0.0.1", id="mapped-ipv4"),
        pytest.param("0x7f.1", "127.0.0.1", id="legacy-ipv4"),
        pytest.param("[fe80::1%eth0]", "fe80::1", id="zoned-ipv6"),
        pytest.param("*.1.example", "*.1.example", id="numeric-subdomain-label"),
    ],
)
def test_normalize_pattern_ip_and_numeric_label(pattern: str, expected: str) -> None:
    """FR-08 / M1"""
    assert normalize_pattern(pattern) == expected
