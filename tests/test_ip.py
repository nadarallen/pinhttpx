from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network

import pytest

import pinhttpx._ip as ip_mod
from pinhttpx import ip_block_reason, is_public_ip
from pinhttpx._ip import IPAddress, coerce_ip, embedded_ipv4, parse_ip_literal, unwrap_mapped

BLOCKED_IPV4_CASES = [
    pytest.param("0.0.0.0", "unspecified", id="this-network"),
    pytest.param("10.0.0.1", "private", id="rfc1918-10"),
    pytest.param("100.64.0.1", "CGNAT", id="cgnat-start"),
    pytest.param("100.127.255.255", "CGNAT", id="cgnat-end"),
    pytest.param("127.0.0.1", "loopback", id="loopback-start"),
    pytest.param("127.255.255.254", "loopback", id="loopback-end"),
    pytest.param("169.254.1.1", "metadata", id="link-local-169-254"),
    pytest.param("172.16.0.1", "private", id="rfc1918-172-start"),
    pytest.param("172.31.255.255", "private", id="rfc1918-172-end"),
    pytest.param("192.0.0.8", "protocol", id="ietf-protocol"),
    pytest.param("192.0.2.1", "documentation", id="test-net-1"),
    pytest.param("192.88.99.1", "6to4", id="6to4-relay"),
    pytest.param("192.168.0.1", "private", id="rfc1918-192"),
    pytest.param("198.18.0.1", "benchmarking", id="benchmark-start"),
    pytest.param("198.19.255.255", "benchmarking", id="benchmark-end"),
    pytest.param("198.51.100.1", "documentation", id="test-net-2"),
    pytest.param("203.0.113.1", "documentation", id="test-net-3"),
    pytest.param("224.0.0.1", "multicast", id="multicast-start"),
    pytest.param("239.255.255.255", "multicast", id="multicast-end"),
    pytest.param("240.0.0.1", "reserved", id="reserved-240"),
    pytest.param("255.255.255.255", "reserved", id="limited-broadcast"),
]

BLOCKED_IPV6_CASES = [
    pytest.param("::1", "loopback", id="loopback"),
    pytest.param("::", "unspecified", id="unspecified"),
    pytest.param("fe80::1", "link-local", id="link-local"),
    pytest.param("fe80::1%eth0", "link-local", id="link-local-zone"),
    pytest.param("fc00::1", "unique local", id="ula-fc00"),
    pytest.param("fd12:3456::1", "unique local", id="ula-fd"),
    pytest.param("ff02::1", "multicast", id="multicast"),
    pytest.param("100::1", "discard", id="discard-only"),
    pytest.param("100:0:0:1::1", "dummy prefix", id="dummy-prefix-rfc9780"),
    pytest.param("2001:2::1", "benchmarking", id="benchmarking-2001-2"),
    pytest.param("2001:db8::1", "documentation", id="doc-2001-db8"),
    pytest.param("2001:10::1", "ORCHID", id="orchid"),
    pytest.param("2001:20::1", "ORCHIDv2", id="orchidv2"),
    pytest.param("3fff::1", "documentation", id="doc-3fff"),
    pytest.param("5f00::1", "Segment Routing", id="srv6-5f00"),
    pytest.param("fec0::1", "site-local", id="site-local"),
    pytest.param("64:ff9b::808:808", "NAT64", id="nat64-well-known"),
    pytest.param("2002:808:808::", "6to4", id="6to4"),
    pytest.param("2001:0:808:808::1", "embeds 255.255.255.254: reserved", id="teredo"),
    pytest.param("2001:0:808:808::f7f7:f7f7", "Teredo", id="teredo-public-endpoints"),
]

PUBLIC_CASES = [
    pytest.param("8.8.8.8", id="google-dns-v4"),
    pytest.param("1.1.1.1", id="cloudflare-dns-v4"),
    pytest.param("93.184.216.34", id="example-com-v4"),
    pytest.param("2606:4700:4700::1111", id="cloudflare-dns-v6"),
    pytest.param("2001:4860:4860::8888", id="google-dns-v6"),
]

MAPPED_CASES = [
    pytest.param("::ffff:127.0.0.1", True, id="mapped-loopback-dotted"),
    pytest.param("::ffff:7f00:1", True, id="mapped-loopback-hex"),
    pytest.param("0:0:0:0:0:ffff:127.0.0.1", True, id="mapped-loopback-expanded"),
    pytest.param("::ffff:10.0.0.1", True, id="mapped-rfc1918"),
    pytest.param("::ffff:8.8.8.8", False, id="mapped-public"),
]

METADATA_CASES = [
    pytest.param("169.254.169.254", id="aws-imds"),
    pytest.param("169.254.0.23", id="aws-time-sync-adjacent"),
    pytest.param("169.254.169.123", id="aws-link-local-123"),
    pytest.param("169.254.169.253", id="aws-dns"),
    pytest.param("169.254.170.2", id="aws-ecs-creds"),
    pytest.param("168.63.129.16", id="azure-wireserver"),
    pytest.param("100.100.100.200", id="alibaba-imds"),
    pytest.param("192.0.0.192", id="oracle-imds"),
    pytest.param("fd00:ec2::254", id="aws-imds-v6"),
    pytest.param("fd00:ec2::23", id="aws-imds-v6-23"),
    pytest.param("fd20:ce::254", id="oracle-imds-v6"),
    pytest.param("fd00:c1::a9fe:a9fe", id="cloud-imds-v6"),
    pytest.param("::ffff:169.254.169.254", id="mapped-aws-imds"),
]


@pytest.mark.parametrize(("addr", "keyword"), BLOCKED_IPV4_CASES)
def test_blocked_ipv4(addr: str, keyword: str) -> None:
    """FR-01 / T1"""
    reason = ip_block_reason(addr)
    assert reason is not None
    assert keyword.lower() in reason.lower()


@pytest.mark.parametrize(("addr", "keyword"), BLOCKED_IPV6_CASES)
def test_blocked_ipv6(addr: str, keyword: str) -> None:
    """FR-01 / T1"""
    reason = ip_block_reason(addr)
    assert reason is not None
    assert keyword.lower() in reason.lower()


@pytest.mark.parametrize("addr", PUBLIC_CASES)
def test_public_addresses_allowed(addr: str) -> None:
    """FR-01"""
    assert ip_block_reason(addr) is None


@pytest.mark.parametrize(("addr", "should_block"), MAPPED_CASES)
def test_ipv4_mapped_classified_by_embedded(addr: str, should_block: bool) -> None:
    """FR-02 / T4"""
    reason = ip_block_reason(addr)
    if should_block:
        assert reason is not None
    else:
        assert reason is None


@pytest.mark.parametrize("addr", METADATA_CASES)
def test_metadata_always_blocked(addr: str) -> None:
    """FR-03 / T2"""
    assert ip_block_reason(addr) == "cloud metadata endpoint"


@pytest.mark.parametrize(
    ("addr", "allow_networks"),
    [
        pytest.param("169.254.0.23", (IPv4Network("169.254.0.0/16"),), id="link-local-0-23"),
        pytest.param("169.254.169.123", (IPv4Network("169.254.0.0/16"),), id="link-local-169-123"),
        pytest.param("169.254.169.254", (IPv4Network("169.254.0.0/16"),), id="link-local-imds"),
        pytest.param("fd00:ec2::254", (IPv6Network("fd00::/8"),), id="aws-v6-ula-allow"),
        pytest.param("168.63.129.16", (IPv4Network("168.63.129.16/32"),), id="azure-wireserver"),
    ],
)
def test_metadata_network_cannot_be_unlocked(
    addr: str, allow_networks: tuple[IPv4Network | IPv6Network, ...]
) -> None:
    """FR-03 / M2 / T2"""
    assert ip_block_reason(addr, allow_networks=allow_networks) == "cloud metadata endpoint"


def test_allow_networks_exempts_private() -> None:
    """FR-08"""
    assert ip_block_reason("10.1.2.3", allow_networks=(IPv4Network("10.0.0.0/8"),)) is None


def test_block_networks_wins_over_allow() -> None:
    """FR-08"""
    reason = ip_block_reason(
        "10.1.2.3",
        allow_networks=(IPv4Network("10.0.0.0/8"),),
        block_networks=(IPv4Network("10.1.0.0/16"),),
    )
    assert reason is not None
    assert "blocked network" in reason


def test_block_networks_blocks_public() -> None:
    """FR-08"""
    reason = ip_block_reason(
        "93.184.216.34",
        block_networks=(IPv4Network("93.184.216.0/24"),),
    )
    assert reason is not None
    assert "93.184.216.0/24" in reason


def test_version_mismatch_never_matches() -> None:
    """FR-01"""
    assert ip_block_reason("10.0.0.1", allow_networks=(IPv6Network("::/0"),)) is not None
    assert ip_block_reason("8.8.8.8", block_networks=(IPv6Network("::/0"),)) is None
    assert ip_block_reason("fc00::1", allow_networks=(IPv4Network("0.0.0.0/0"),)) is not None


@pytest.mark.parametrize(
    "bad_networks",
    [
        pytest.param(["8.8.8.0/24"], id="str-element"),
        pytest.param((IPv4Address("8.8.8.8"),), id="address-element"),
        pytest.param(IPv4Network("10.0.0.0/8"), id="bare-v4-network"),
        pytest.param(IPv6Network("2001:db8::/32"), id="bare-v6-network"),
        pytest.param("8.8.8.0/24", id="bare-str"),
        pytest.param([123], id="int-element"),
        pytest.param([None], id="none-element"),
    ],
)
def test_block_networks_rejects_non_network_elements(bad_networks: object) -> None:
    """FR-08 / S1"""
    with pytest.raises(TypeError):
        ip_block_reason("8.8.8.8", block_networks=bad_networks)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "bad_networks",
    [
        pytest.param(["10.0.0.0/8"], id="str-element"),
        pytest.param((IPv4Address("10.0.0.1"),), id="address-element"),
        pytest.param(IPv4Network("10.0.0.0/8"), id="bare-v4-network"),
        pytest.param(IPv6Network("fc00::/7"), id="bare-v6-network"),
        pytest.param("10.0.0.0/8", id="bare-str"),
        pytest.param([None], id="none-element"),
    ],
)
def test_allow_networks_rejects_non_network_elements(bad_networks: object) -> None:
    """FR-08 / S1"""
    with pytest.raises(TypeError):
        ip_block_reason("10.0.0.1", allow_networks=bad_networks)  # type: ignore[arg-type]


def test_mapped_v6_networks_apply_to_unwrapped_v4() -> None:
    """FR-02 / FR-08 / N3"""
    blocked_all = ip_block_reason("::ffff:8.8.8.8", block_networks=(IPv6Network("::ffff:0:0/96"),))
    assert blocked_all is not None
    assert "blocked network" in blocked_all

    blocked_sub = ip_block_reason(
        "::ffff:8.8.8.8", block_networks=(IPv6Network("::ffff:8.8.8.0/120"),)
    )
    assert blocked_sub is not None
    assert (
        ip_block_reason("8.8.8.8", block_networks=(IPv6Network("::ffff:8.8.8.0/120"),)) is not None
    )
    assert (
        ip_block_reason("::ffff:1.1.1.1", block_networks=(IPv6Network("::ffff:8.8.8.0/120"),))
        is None
    )
    assert (
        ip_block_reason("::ffff:10.0.0.1", allow_networks=(IPv6Network("::ffff:10.0.0.0/104"),))
        is None
    )
    assert (
        ip_block_reason("::ffff:169.254.169.254", allow_networks=(IPv6Network("::ffff:0:0/96"),))
        == "cloud metadata endpoint"
    )


def test_is_global_fallback_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """FR-01 / T1"""
    monkeypatch.setattr(ip_mod, "BLOCKED_TABLE", ())
    assert ip_block_reason("10.0.0.1") == "not globally routable"


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        pytest.param("example.com", "does not appear", id="hostname"),
        pytest.param("", "does not appear", id="empty"),
        pytest.param("1.2.3", "does not appear", id="short-ipv4"),
        pytest.param("127.0.0.1%eth0", "Zone ID", id="ipv4-zone-id"),
        pytest.param("fe80::1%", "zone ID", id="empty-zone-id"),
    ],
)
def test_invalid_ip_raises_value_error(raw: str, match: str) -> None:
    """ARCHITECTURE 3.2"""
    with pytest.raises(ValueError, match=match):
        ip_block_reason(raw)


def test_coerce_and_unwrap_helpers() -> None:
    """FR-02 / T4"""
    zoned = IPv6Address("fe80::1%eth0")
    stripped = coerce_ip(zoned)
    assert isinstance(stripped, IPv6Address)
    assert stripped.scope_id is None
    assert stripped == IPv6Address("fe80::1")

    assert unwrap_mapped(IPv6Address("::ffff:127.0.0.1")) == IPv4Address("127.0.0.1")
    assert unwrap_mapped(IPv4Address("8.8.8.8")) == IPv4Address("8.8.8.8")


ALL_VALID_IP_CASES: list[str] = [
    *(str(param.values[0]) for param in BLOCKED_IPV4_CASES),
    *(str(param.values[0]) for param in BLOCKED_IPV6_CASES),
    *(str(param.values[0]) for param in PUBLIC_CASES),
    *(str(param.values[0]) for param in MAPPED_CASES),
    *(str(param.values[0]) for param in METADATA_CASES),
]


@pytest.mark.parametrize("addr", ALL_VALID_IP_CASES)
def test_is_public_ip_matches_reason(addr: str) -> None:
    """ARCHITECTURE 3.2"""
    assert is_public_ip(addr) == (ip_block_reason(addr) is None)


@pytest.mark.parametrize(
    ("addr", "expected", "subset"),
    [
        pytest.param("64:ff9b::7f00:1", (IPv4Address("127.0.0.1"),), False, id="nat64"),
        pytest.param("64:ff9b:1:7f00:0:100::", (IPv4Address("127.0.0.1"),), True, id="nat64-local"),
        pytest.param(
            "64:ff9b:1:80a:0:1:0:0", (IPv4Address("10.0.0.1"),), True, id="nat64-local-56"
        ),
        pytest.param(
            "64:ff9b:1:808:a:0:100:0", (IPv4Address("10.0.0.1"),), True, id="nat64-local-64"
        ),
        pytest.param(
            "64:ff9b:1::a9fe:a9fe", (IPv4Address("169.254.169.254"),), True, id="nat64-local-low"
        ),
        pytest.param("2002:a9fe:a9fe::1", (IPv4Address("169.254.169.254"),), False, id="6to4"),
        pytest.param(
            "2001:0:808:808:0:0:80ff:fffe",
            (IPv4Address("8.8.8.8"), IPv4Address("127.0.0.1")),
            False,
            id="teredo",
        ),
        pytest.param("::7f00:1", (IPv4Address("127.0.0.1"),), False, id="compat"),
        pytest.param("::ffff:0:7f00:1", (IPv4Address("127.0.0.1"),), False, id="siit"),
        pytest.param("2606:4700::1", (), False, id="plain"),
    ],
)
def test_embedded_ipv4_extraction(
    addr: str, expected: tuple[IPv4Address, ...], subset: bool
) -> None:
    """FR-16 / T5"""
    extracted = embedded_ipv4(IPv6Address(addr))
    if subset:
        for item in expected:
            assert item in extracted
    else:
        assert extracted == expected


_TRANSITION_ALLOW = (
    IPv6Network("64:ff9b::/96"),
    IPv6Network("64:ff9b:1::/48"),
    IPv6Network("2002::/16"),
    IPv6Network("2001::/32"),
)


@pytest.mark.parametrize(
    "addr",
    [
        pytest.param("64:ff9b::a9fe:a9fe", id="nat64-metadata"),
        pytest.param("64:ff9b::7f00:1", id="nat64-loopback"),
        pytest.param("64:ff9b::a00:1", id="nat64-rfc1918"),
        pytest.param("64:ff9b:1:7f00:0:100::", id="nat64-local-loopback"),
        pytest.param("64:ff9b:1:80a:0:1:0:0", id="nat64-local-56-rfc1918"),
        pytest.param("64:ff9b:1:808:a:0:100:0", id="nat64-local-64-rfc1918"),
        pytest.param("2002:a9fe:a9fe::", id="6to4-metadata"),
        pytest.param("2002:7f00:1::", id="6to4-loopback"),
        pytest.param("2001:0:808:808:0:0:80ff:fffe", id="teredo-client-loopback"),
        pytest.param("2001:0:7f00:1::", id="teredo-server-loopback"),
    ],
)
def test_embedded_ipv4_is_classified_even_when_prefix_allowed(addr: str) -> None:
    """FR-16 / M2 / T5"""
    reason = ip_block_reason(addr, allow_networks=_TRANSITION_ALLOW)
    assert reason is not None
    assert reason.startswith("embeds ")


def test_allowed_nat64_prefix_still_allows_public_embedded() -> None:
    """FR-16 / M2"""
    reason = ip_block_reason("64:ff9b::808:808", allow_networks=(IPv6Network("64:ff9b::/96"),))
    assert reason is None


def test_embedded_private_allowed_only_if_inner_allowed() -> None:
    """FR-16"""
    reason = ip_block_reason("64:ff9b::a00:1", allow_networks=(IPv6Network("64:ff9b::/96"),))
    assert reason is not None
    assert (
        ip_block_reason(
            "64:ff9b::a00:1",
            allow_networks=(IPv6Network("64:ff9b::/96"), IPv4Network("10.0.0.0/8")),
        )
        is None
    )


def test_embedded_metadata_never_unlockable() -> None:
    """FR-03 / FR-16 / T2 / T5"""
    reason = ip_block_reason(
        "64:ff9b::a9fe:a9fe",
        allow_networks=(IPv6Network("64:ff9b::/96"), IPv4Network("169.254.0.0/16")),
    )
    assert reason is not None
    assert "cloud metadata endpoint" in reason


def test_block_networks_applies_to_embedded() -> None:
    """FR-08 / FR-16"""
    reason = ip_block_reason(
        "64:ff9b::808:808",
        allow_networks=(IPv6Network("64:ff9b::/96"),),
        block_networks=(IPv4Network("8.8.8.0/24"),),
    )
    assert reason is not None
    assert reason.startswith("embeds 8.8.8.8: in blocked network")


def test_compat_excludes_unspecified_and_loopback() -> None:
    """FR-02 / FR-16 / ARCHITECTURE 4.3 / N1"""
    assert embedded_ipv4(IPv6Address("::")) == ()
    assert embedded_ipv4(IPv6Address("::1")) == ()
    assert embedded_ipv4(IPv6Address("::2")) == (IPv4Address("0.0.0.2"),)
    assert ip_block_reason("::", allow_networks=(IPv6Network("::/96"),)) is None
    assert ip_block_reason("::1", allow_networks=(IPv6Network("::/96"),)) is None
    compat_reason = ip_block_reason("::2", allow_networks=(IPv6Network("::/96"),))
    assert compat_reason is not None
    assert compat_reason.startswith("embeds 0.0.0.2:")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        pytest.param("2130706433", IPv4Address("127.0.0.1"), id="decimal-32bit"),
        pytest.param("0x7f000001", IPv4Address("127.0.0.1"), id="hex-32bit"),
        pytest.param("017700000001", IPv4Address("127.0.0.1"), id="octal-32bit"),
        pytest.param("0x7f.1", IPv4Address("127.0.0.1"), id="hex-2part"),
        pytest.param("127.1", IPv4Address("127.0.0.1"), id="short-2part"),
        pytest.param("127.0.1", IPv4Address("127.0.0.1"), id="short-3part"),
        pytest.param("0x7f.0x0.0x0.0x1", IPv4Address("127.0.0.1"), id="hex-4part"),
        pytest.param("0177.0.0.1", IPv4Address("127.0.0.1"), id="octal-dotted"),
        pytest.param("127.0.0.1.", IPv4Address("127.0.0.1"), id="trailing-dot"),
        pytest.param("0251.0376.0251.0376", IPv4Address("169.254.169.254"), id="octal-imds"),
        pytest.param("2852039166", IPv4Address("169.254.169.254"), id="decimal-imds"),
        pytest.param("0xa9fea9fe", IPv4Address("169.254.169.254"), id="hex-imds"),
        pytest.param("0", IPv4Address("0.0.0.0"), id="zero"),
        pytest.param("8.8.8.8", IPv4Address("8.8.8.8"), id="dotted-public"),
    ],
)
def test_parse_legacy_ipv4(raw: str, expected: IPAddress) -> None:
    """FR-04 / T3"""
    assert parse_ip_literal(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        pytest.param("[::1]", IPv6Address("::1"), id="bracketed-loopback"),
        pytest.param("::1", IPv6Address("::1"), id="unbracketed-loopback"),
        pytest.param("[fe80::1%eth0]", IPv6Address("fe80::1"), id="bracketed-zone"),
        pytest.param("[::ffff:127.0.0.1]", IPv6Address("::ffff:127.0.0.1"), id="bracketed-mapped"),
    ],
)
def test_parse_ipv6_literal(raw: str, expected: IPv6Address) -> None:
    """FR-02 / T4"""
    parsed = parse_ip_literal(raw)
    assert parsed == expected
    assert isinstance(parsed, IPv6Address)
    assert parsed.scope_id is None


@pytest.mark.parametrize(
    "host",
    [
        pytest.param("example.com", id="domain"),
        pytest.param("localhost", id="localhost"),
        pytest.param("1.example", id="leading-digit-label"),
        pytest.param("0x.example", id="hex-prefix-label"),
        pytest.param("xn--80ak6aa92e.com", id="punycode"),
        pytest.param("", id="empty"),
        pytest.param(".", id="root-dot"),
        pytest.param("127.0.0.1\n", id="trailing-newline"),
        pytest.param("127\n.0.0.1", id="embedded-newline"),
        pytest.param("0x7f\n.1", id="hex-embedded-newline"),
    ],
)
def test_parse_returns_none_for_names(host: str) -> None:
    """FR-04 / S2 (fullmatch rejects newline-suffixed parts as non-numeric)"""
    assert parse_ip_literal(host) is None


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        pytest.param("4294967296", "out of range", id="decimal-overflow"),
        pytest.param("0x100000000", "out of range", id="hex-overflow"),
        pytest.param("1.2.3.4.5", "Too many parts", id="five-parts"),
        pytest.param("256.1.1.1", "out of range", id="first-octet-overflow"),
        pytest.param("1.2.3.256", "out of range", id="last-octet-overflow"),
        pytest.param("1..2.3", "Empty part", id="empty-part"),
        pytest.param("08.1.1.1", "Invalid octal IPv4 part", id="invalid-octal"),
        pytest.param("0x", "Empty hexadecimal", id="bare-0x"),
        pytest.param("1.2.65536", "out of range", id="16bit-last-part-overflow"),
        pytest.param("127.0.0.1..", "Empty part", id="double-trailing-dot"),
        pytest.param("[127.0.0.1]", "must be IPv6", id="bracketed-ipv4"),
        pytest.param("[::1", "Malformed bracketed", id="unclosed-bracket"),
        pytest.param("[::1]\n", "Malformed bracketed", id="bracketed-trailing-newline"),
        pytest.param("::1\n", "does not appear", id="ipv6-trailing-newline"),
        pytest.param("127.0.0.1%eth0", "Zone ID", id="ipv4-zone"),
    ],
)
def test_parse_rejects_malformed_numeric(raw: str, match: str) -> None:
    """FR-04 / T3"""
    with pytest.raises(ValueError, match=match):
        parse_ip_literal(raw)
