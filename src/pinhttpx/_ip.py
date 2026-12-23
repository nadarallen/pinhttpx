"""Pure IP address classification, metadata blocking, and literal parsing."""

from __future__ import annotations

import re
from collections.abc import Iterable
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address
from typing import TypeAlias

__all__ = [
    "BLOCKED_TABLE",
    "METADATA_NETWORKS",
    "IPAddress",
    "IPNetwork",
    "coerce_ip",
    "embedded_ipv4",
    "ip_block_reason",
    "is_public_ip",
    "parse_ip_literal",
    "unwrap_mapped",
]

IPAddress: TypeAlias = IPv4Address | IPv6Address
IPNetwork: TypeAlias = IPv4Network | IPv6Network

METADATA_NETWORKS: tuple[IPNetwork, ...] = (
    IPv4Network("169.254.0.0/16"),
    IPv4Network("168.63.129.16/32"),
    IPv4Network("100.100.100.200/32"),
    IPv4Network("192.0.0.192/32"),
    IPv6Network("fd00:ec2::/32"),
    IPv6Network("fd20:ce::254/128"),
    IPv6Network("fd00:c1::a9fe:a9fe/128"),
)

# Explicit table for deterministic block reasons across Python 3.10..3.14;
# step 7 (ipaddress.is_global) remains a fail-closed fallback for unenumerated
# ranges whose stdlib classification can vary across patch releases.
BLOCKED_TABLE: tuple[tuple[IPNetwork, str], ...] = (
    # IPv4 non-public ranges
    (IPv4Network("0.0.0.0/8"), "unspecified / 'this network' (RFC 1122)"),
    (IPv4Network("10.0.0.0/8"), "private network (RFC 1918)"),
    (IPv4Network("100.64.0.0/10"), "CGNAT / shared address space (RFC 6598)"),
    (IPv4Network("127.0.0.0/8"), "loopback"),
    (IPv4Network("169.254.0.0/16"), "link-local"),
    (IPv4Network("172.16.0.0/12"), "private network (RFC 1918)"),
    (IPv4Network("192.0.0.0/24"), "IETF protocol assignments (RFC 6890)"),
    (IPv4Network("192.0.2.0/24"), "documentation (TEST-NET-1)"),
    (IPv4Network("192.88.99.0/24"), "6to4 relay anycast (deprecated, RFC 7526)"),
    (IPv4Network("192.168.0.0/16"), "private network (RFC 1918)"),
    (IPv4Network("198.18.0.0/15"), "benchmarking (RFC 2544)"),
    (IPv4Network("198.51.100.0/24"), "documentation (TEST-NET-2)"),
    (IPv4Network("203.0.113.0/24"), "documentation (TEST-NET-3)"),
    (IPv4Network("224.0.0.0/4"), "multicast"),
    (IPv4Network("240.0.0.0/4"), "reserved / limited broadcast"),
    # IPv6 non-public ranges (specific prefixes before ::/96)
    (IPv6Network("::1/128"), "loopback"),
    (IPv6Network("::/128"), "unspecified"),
    (IPv6Network("::/96"), "IPv4-compatible IPv6 (deprecated)"),
    (IPv6Network("::ffff:0:0:0/96"), "IPv4-translated (SIIT)"),
    (IPv6Network("64:ff9b::/96"), "NAT64 well-known prefix (RFC 6052)"),
    (IPv6Network("64:ff9b:1::/48"), "NAT64 local-use prefix (RFC 8215)"),
    (IPv6Network("100::/64"), "discard-only (RFC 6666)"),
    (IPv6Network("100:0:0:1::/64"), "dummy prefix (RFC 9780)"),
    (IPv6Network("2001::/32"), "Teredo tunneling"),
    (IPv6Network("2001:2::/48"), "benchmarking (RFC 5180)"),
    (IPv6Network("2001:10::/28"), "ORCHID (deprecated, RFC 4843)"),
    (IPv6Network("2001:20::/28"), "ORCHIDv2 (RFC 7343)"),
    (IPv6Network("2001:db8::/32"), "documentation (RFC 3849)"),
    (IPv6Network("2002::/16"), "6to4 tunneling"),
    (IPv6Network("3fff::/20"), "documentation (RFC 9637)"),
    (IPv6Network("5f00::/16"), "Segment Routing IPv6 (RFC 9602)"),
    (IPv6Network("fc00::/7"), "unique local address (ULA)"),
    (IPv6Network("fe80::/10"), "link-local"),
    (IPv6Network("fec0::/10"), "site-local (deprecated, RFC 3879)"),
    (IPv6Network("ff00::/8"), "multicast"),
)


_NAT64_WELL_KNOWN = IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = IPv6Network("64:ff9b:1::/48")
_6TO4_NET = IPv6Network("2002::/16")
_TEREDO_NET = IPv6Network("2001::/32")
_COMPAT_NET = IPv6Network("::/96")
_SIIT_NET = IPv6Network("::ffff:0:0:0/96")
_MAPPED_V4_NET = IPv6Network("::ffff:0:0/96")
_UNSPECIFIED_V6 = IPv6Address("::")
_LOOPBACK_V6 = IPv6Address("::1")


def _in_network(addr: IPAddress, net: IPNetwork) -> bool:
    if isinstance(addr, IPv4Address) and isinstance(net, IPv4Network):
        return addr in net
    if isinstance(addr, IPv6Address) and isinstance(net, IPv6Network):
        return addr in net
    return False


def _validate_networks(nets: Iterable[IPNetwork], name: str) -> tuple[IPNetwork, ...]:
    if isinstance(nets, (IPv4Network, IPv6Network, str, bytes)):
        raise TypeError(
            f"{name} must be an iterable of IPv4Network or IPv6Network, not {type(nets).__name__}"
        )
    out: list[IPNetwork] = []
    for item in nets:
        if not isinstance(item, (IPv4Network, IPv6Network)):
            raise TypeError(
                f"{name} elements must be IPv4Network or IPv6Network, got {type(item).__name__}"
            )
        # Step 1 unwraps ::ffff:a.b.c.d to IPv4 before checking lists, so normalise
        # ::ffff:0:0/96-contained IPv6 networks to IPv4 equivalents to preserve intent.
        if isinstance(item, IPv6Network) and item.subnet_of(_MAPPED_V4_NET):
            item = IPv4Network((int(item.network_address) & 0xFFFFFFFF, item.prefixlen - 96))
        out.append(item)
    return tuple(out)


def unwrap_mapped(ip: IPAddress) -> IPAddress:
    """Unwrap an IPv4-mapped IPv6 address (``::ffff:a.b.c.d``) to IPv4."""
    if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def coerce_ip(ip: str | IPAddress) -> IPAddress:
    """Parse ``ip`` into an ``IPAddress``, stripping any IPv6 ``%zone`` ID."""
    if isinstance(ip, IPv4Address):
        return ip
    if isinstance(ip, IPv6Address):
        if ip.scope_id is not None:
            return IPv6Address(ip.packed)
        return ip
    if "%" in ip:
        addr_part, _, zone = ip.partition("%")
        if not zone or "%" in zone:
            raise ValueError(f"Invalid zone ID in IP address: {ip!r}")
        parsed = ip_address(addr_part)
        if isinstance(parsed, IPv4Address):
            raise ValueError(f"Zone ID is not valid on an IPv4 address: {ip!r}")
        return parsed
    return ip_address(ip)


def embedded_ipv4(ip: IPv6Address) -> tuple[IPv4Address, ...]:
    """Return embedded IPv4 addresses extracted from IPv6 transition ranges."""
    raw = ip.packed
    if ip in _NAT64_WELL_KNOWN:
        return (IPv4Address(raw[12:16]),)
    if ip in _NAT64_LOCAL:
        candidates = (
            IPv4Address(bytes((raw[6], raw[7], raw[9], raw[10]))),  # RFC 6052 /48
            IPv4Address(bytes((raw[7], raw[9], raw[10], raw[11]))),  # RFC 6052 /56
            IPv4Address(raw[9:13]),  # RFC 6052 /64
            IPv4Address(raw[12:16]),  # RFC 6052 /96
        )
        return tuple(dict.fromkeys(candidates))
    if ip in _6TO4_NET:
        return (IPv4Address(raw[2:6]),)
    if ip in _TEREDO_NET:
        server = IPv4Address(raw[4:8])
        client = IPv4Address(bytes(b ^ 0xFF for b in raw[12:16]))
        return (server,) if server == client else (server, client)
    if ip in _SIIT_NET:
        return (IPv4Address(raw[12:16]),)
    if ip in _COMPAT_NET and ip not in (_UNSPECIFIED_V6, _LOOPBACK_V6):
        return (IPv4Address(raw[12:16]),)
    return ()


def _classify_unwrapped(
    addr: IPAddress,
    allow_nets: tuple[IPNetwork, ...],
    block_nets: tuple[IPNetwork, ...],
) -> str | None:
    for net in METADATA_NETWORKS:
        if _in_network(addr, net):
            return "cloud metadata endpoint"

    for net in block_nets:
        if _in_network(addr, net):
            return f"in blocked network {net}"

    if isinstance(addr, IPv6Address):
        for embedded in embedded_ipv4(addr):
            inner_reason = _classify_unwrapped(embedded, allow_nets, block_nets)
            if inner_reason is not None:
                return f"embeds {embedded}: {inner_reason}"

    for net in allow_nets:
        if _in_network(addr, net):
            return None

    for net, reason in BLOCKED_TABLE:
        if _in_network(addr, net):
            return reason

    if not addr.is_global:
        return "not globally routable"

    return None


def ip_block_reason(
    ip: str | IPAddress,
    *,
    allow_networks: Iterable[IPNetwork] = (),
    block_networks: Iterable[IPNetwork] = (),
) -> str | None:
    """Return a human-readable block reason for ``ip``, or ``None`` if allowed."""
    addr = unwrap_mapped(coerce_ip(ip))
    allow_nets = _validate_networks(allow_networks, "allow_networks")
    block_nets = _validate_networks(block_networks, "block_networks")
    return _classify_unwrapped(addr, allow_nets, block_nets)


def is_public_ip(ip: str | IPAddress) -> bool:
    """Return ``True`` if ``ip`` is allowed under the default network policy."""
    return ip_block_reason(ip) is None


# Every dot-separated numeric-looking segment is hex (possibly empty after 0x, so
# a lone "0x" is still recognised as numeric-looking and rejected) or digits.
_NUMERIC_PART_RE = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)", re.IGNORECASE | re.ASCII)


def _parse_ipv4_part(part: str) -> int:
    if part[:2].lower() == "0x":
        if len(part) == 2:
            raise ValueError("Empty hexadecimal literal in IPv4 address")
        base, kind = 16, "hexadecimal"
    elif len(part) > 1 and part.startswith("0"):
        base, kind = 8, "octal"
    else:
        base, kind = 10, "decimal"
    try:
        return int(part, base)
    except ValueError as exc:
        raise ValueError(f"Invalid {kind} IPv4 part: {part!r}") from exc


def parse_ip_literal(host: str) -> IPAddress | None:
    """Parse an IPv6 or legacy IPv4 literal; return ``None`` for non-numeric hostnames.

    A lone ``0x`` is treated as numeric-looking and rejected with ``ValueError``.
    """
    if not host:
        return None

    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")):
            raise ValueError(f"Malformed bracketed IP literal: {host!r}")
        inner = host[1:-1]
        if ":" not in inner:
            raise ValueError(f"Bracketed IP literal must be IPv6: {host!r}")
        return coerce_ip(inner)

    if ":" in host:
        return coerce_ip(host)

    candidate = host[:-1] if host.endswith(".") else host
    if not candidate:
        return None

    if "%" in candidate:
        addr_part, _, _zone = candidate.partition("%")
        addr_parts = addr_part.split(".")
        if (
            addr_part
            and any(addr_parts)
            and all(not p or _NUMERIC_PART_RE.fullmatch(p) is not None for p in addr_parts)
        ):
            raise ValueError(f"Zone ID is not valid on an IPv4 address: {host!r}")
        return None

    parts = candidate.split(".")
    non_empty = [p for p in parts if p]
    if not non_empty or not all(_NUMERIC_PART_RE.fullmatch(p) is not None for p in non_empty):
        return None

    if any(p == "" for p in parts):
        raise ValueError(f"Empty part in numeric IP literal: {host!r}")
    if len(parts) > 4:
        raise ValueError(f"Too many parts in numeric IP literal: {host!r}")

    values = [_parse_ipv4_part(p) for p in parts]
    for octet in values[:-1]:
        if octet > 0xFF:
            raise ValueError(f"IPv4 octet out of range in {host!r}")

    last_limit = (1 << (8 * (5 - len(values)))) - 1
    if values[-1] > last_limit:
        raise ValueError(f"IPv4 trailing part out of range in {host!r}")

    ip_int = values[-1]
    for idx, octet in enumerate(values[:-1]):
        ip_int |= octet << (8 * (3 - idx))
    return IPv4Address(ip_int)
