"""Frozen, validated SSRF Policy configuration and evaluation helpers."""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_network

from pinhttpx._hosts import METADATA_HOSTNAMES, host_matches, normalize_host, normalize_pattern
from pinhttpx._ip import IPAddress, IPNetwork, ip_block_reason

__all__ = ["Policy"]


_SCHEME_RE = re.compile(r"[a-z][a-z0-9+.-]*", re.ASCII)


def _normalize_schemes(schemes: Iterable[str]) -> frozenset[str]:
    if isinstance(schemes, (str, bytes)):
        raise ValueError("allowed_schemes must be an iterable of scheme strings")
    result: set[str] = set()
    for item in schemes:
        if not isinstance(item, str):
            raise ValueError(f"allowed_schemes entries must be str, got {type(item).__name__}")
        cleaned = item.strip().lower()
        if not cleaned:
            raise ValueError("allowed_schemes entries must not be empty")
        if _SCHEME_RE.fullmatch(cleaned) is None:
            raise ValueError(f"allowed_schemes entry is not a valid scheme: {item!r}")
        result.add(cleaned)
    if not result:
        raise ValueError("allowed_schemes must not be empty")
    return frozenset(result)


def _normalize_ports(ports: Iterable[int] | None) -> frozenset[int] | None:
    if ports is None:
        return None
    if isinstance(ports, (str, bytes)):
        raise ValueError("allowed_ports must be an iterable of int or None")
    result: set[int] = set()
    for item in ports:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ValueError(f"allowed_ports entries must be int, got {type(item).__name__}")
        if item < 1 or item > 65535:
            raise ValueError(f"allowed_ports entry out of range 1..65535: {item}")
        result.add(item)
    return frozenset(result)


def _normalize_patterns(patterns: Iterable[str], field: str) -> tuple[str, ...]:
    if isinstance(patterns, (str, bytes)):
        raise ValueError(f"{field} must be an iterable of host patterns")
    result: list[str] = []
    for item in patterns:
        if not isinstance(item, str):
            raise ValueError(f"{field} entries must be str, got {type(item).__name__}")
        try:
            result.append(normalize_pattern(item))
        except ValueError as exc:
            raise ValueError(f"Invalid pattern in {field}: {exc}") from exc
    return tuple(result)


def _normalize_networks(networks: Iterable[str | IPNetwork], field: str) -> tuple[IPNetwork, ...]:
    if isinstance(networks, (str, bytes, IPv4Network, IPv6Network)):
        raise ValueError(f"{field} must be an iterable of CIDR strings or IPNetwork objects")
    result: list[IPNetwork] = []
    for item in networks:
        if isinstance(item, (IPv4Network, IPv6Network)):
            result.append(item)
        elif isinstance(item, str):
            try:
                result.append(ip_network(item, strict=False))
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR in {field}: {item!r}") from exc
        else:
            raise ValueError(f"{field} entries must be str or IPNetwork, got {type(item).__name__}")
    return tuple(result)


@dataclass(frozen=True, slots=True, init=False)
class Policy:
    """Immutable, construction-validated SSRF security policy.

    Host and network tuple fields preserve caller order and duplicates, so
    equality depends on entry order.

    Attributes:
        reject_content_encoding: When ``True`` (default), reject non-identity
            ``Content-Encoding`` responses before decoding so
            ``max_response_bytes`` bounds the decoded payload and mitigates
            decompression bombs (CVE-2026-142228 in httpx through 0.29.0).
            Setting ``False`` disables this check and leaves the decoded body
            size with no decoded-size limit (``max_response_bytes`` counts
            wire bytes only).
    """

    allowed_schemes: frozenset[str]
    allowed_ports: frozenset[int] | None
    allowed_hosts: tuple[str, ...]
    blocked_hosts: tuple[str, ...]
    allow_networks: tuple[IPNetwork, ...]
    block_networks: tuple[IPNetwork, ...]
    max_response_bytes: int | None
    max_redirects: int
    total_timeout: float | None
    reject_content_encoding: bool
    allow_unsafe_extensions: bool

    def __init__(
        self,
        *,
        allowed_schemes: Iterable[str] = ("http", "https"),
        allowed_ports: Iterable[int] | None = (80, 443),
        allowed_hosts: Iterable[str] = (),
        blocked_hosts: Iterable[str] = (),
        allow_networks: Iterable[str | IPNetwork] = (),
        block_networks: Iterable[str | IPNetwork] = (),
        max_response_bytes: int | None = 10 * 1024 * 1024,
        max_redirects: int = 5,
        total_timeout: float | None = 30.0,
        reject_content_encoding: bool = True,
        allow_unsafe_extensions: bool = False,
    ) -> None:
        schemes = _normalize_schemes(allowed_schemes)
        ports = _normalize_ports(allowed_ports)
        allow_host_tuple = _normalize_patterns(allowed_hosts, "allowed_hosts")
        block_host_tuple = _normalize_patterns(blocked_hosts, "blocked_hosts")
        allow_net_tuple = _normalize_networks(allow_networks, "allow_networks")
        block_net_tuple = _normalize_networks(block_networks, "block_networks")

        if max_response_bytes is not None:
            if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int):
                raise ValueError(
                    "max_response_bytes must be a positive int or None, "
                    f"got {type(max_response_bytes).__name__}"
                )
            if max_response_bytes <= 0:
                raise ValueError(f"max_response_bytes must be > 0, got {max_response_bytes}")

        if isinstance(max_redirects, bool) or not isinstance(max_redirects, int):
            raise ValueError(
                f"max_redirects must be a non-negative int, got {type(max_redirects).__name__}"
            )
        if max_redirects < 0:
            raise ValueError(f"max_redirects must be >= 0, got {max_redirects}")

        timeout_val: float | None
        if total_timeout is None:
            timeout_val = None
        else:
            if isinstance(total_timeout, bool) or not isinstance(total_timeout, (int, float)):
                raise ValueError(
                    "total_timeout must be a positive number or None, "
                    f"got {type(total_timeout).__name__}"
                )
            try:
                timeout_val = float(total_timeout)
            except OverflowError as exc:
                raise ValueError(
                    f"total_timeout is too large to represent as float: {total_timeout!r}"
                ) from exc
            if not math.isfinite(timeout_val) or timeout_val <= 0:
                raise ValueError(f"total_timeout must be finite and > 0, got {total_timeout!r}")

        if not isinstance(reject_content_encoding, bool):
            raise ValueError(
                "reject_content_encoding must be bool, "
                f"got {type(reject_content_encoding).__name__}"
            )
        if not isinstance(allow_unsafe_extensions, bool):
            raise ValueError(
                "allow_unsafe_extensions must be bool, "
                f"got {type(allow_unsafe_extensions).__name__}"
            )

        object.__setattr__(self, "allowed_schemes", schemes)
        object.__setattr__(self, "allowed_ports", ports)
        object.__setattr__(self, "allowed_hosts", allow_host_tuple)
        object.__setattr__(self, "blocked_hosts", block_host_tuple)
        object.__setattr__(self, "allow_networks", allow_net_tuple)
        object.__setattr__(self, "block_networks", block_net_tuple)
        object.__setattr__(self, "max_response_bytes", max_response_bytes)
        object.__setattr__(self, "max_redirects", max_redirects)
        object.__setattr__(self, "total_timeout", timeout_val)
        object.__setattr__(self, "reject_content_encoding", reject_content_encoding)
        object.__setattr__(self, "allow_unsafe_extensions", allow_unsafe_extensions)

    def host_denial(self, host: str) -> str | None:
        """Return a denial reason for ``host``, or ``None`` if permitted by host rules."""
        try:
            normalized = normalize_host(host)
        except ValueError:
            return "invalid IDNA host"

        if not normalized:
            return "empty host"

        if normalized in METADATA_HOSTNAMES:
            return "cloud metadata hostname"

        if host_matches(normalized, self.blocked_hosts):
            return "host is in blocked_hosts"

        if self.allowed_hosts and not host_matches(normalized, self.allowed_hosts):
            return "host is not in allowed_hosts"

        return None

    def address_denial(self, ip: str | IPAddress) -> str | None:
        """Return a denial reason for ``ip`` under this policy, or ``None`` if allowed."""
        return ip_block_reason(
            ip,
            allow_networks=self.allow_networks,
            block_networks=self.block_networks,
        )

    def effective_port(self, scheme: str, port: int | None) -> int:
        """Return ``port`` if explicit, otherwise the default port for ``scheme`` (or ``0``)."""
        if port is not None:
            return port
        lowered = scheme.lower()
        if lowered == "http":
            return 80
        if lowered == "https":
            return 443
        return 0
