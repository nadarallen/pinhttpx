"""Host normalisation, wildcard pattern matching, and metadata hostnames."""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable

import idna

from pinhttpx._ip import parse_ip_literal, unwrap_mapped

__all__ = [
    "METADATA_HOSTNAMES",
    "host_matches",
    "normalize_host",
    "normalize_pattern",
]

_UTS46_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
# ASCII and fullwidth IPv6 delimiters (:, [, ])
_IPV6_MARKERS = (":", "[", "]", "\uff1a", "\uff3b", "\uff3d")


def _has_disallowed_control_or_space(label: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in label)


def _encode_idna_label(label: str, original_host: str) -> str:
    try:
        return idna.encode(label, uts46=True).decode("ascii")
    except idna.IDNAError as exc:
        raise ValueError(f"Invalid IDNA host {original_host!r}: {exc}") from exc


def normalize_host(host: str) -> str:
    """Normalise a hostname to A-labels or canonical IP literal without a trailing dot.

    Non-ASCII inputs are UTS #46 / NFKC mapped before IP-literal detection so
    compatibility digits and dots (such as fullwidth ``127.0.0.1``) normalise
    to their canonical ASCII IP literal. IP literals are canonicalised via
    ``parse_ip_literal`` with IPv4-mapped IPv6 addresses unwrapped to IPv4 and
    IPv6 brackets and zone IDs stripped.
    """
    h = host.strip()
    if not h:
        return ""

    if any(ch in h for ch in _IPV6_MARKERS):
        candidate = h if h.isascii() else unicodedata.normalize("NFKC", h)
        candidate = candidate.translate(_UTS46_DOTS)
        if _has_disallowed_control_or_space(candidate):
            raise ValueError(f"Invalid whitespace or control character in host: {host!r}")
        ip = parse_ip_literal(candidate)
        if ip is not None:
            return str(unwrap_mapped(ip))
        raise ValueError(f"Invalid IPv6 host literal: {host!r}")

    h = h.translate(_UTS46_DOTS)
    if h.endswith("."):
        h = h[:-1]
    if not h:
        return ""
    if "%" in h:
        raise ValueError(f"Percent sign not permitted in host: {host!r}")

    out_labels: list[str] = []
    for label in h.split("."):
        if not label:
            raise ValueError(f"Empty label in host: {host!r}")
        if label.isascii():
            if _has_disallowed_control_or_space(label):
                raise ValueError(f"Invalid whitespace or control character in host: {host!r}")
            low = label.lower()
            if low.startswith("xn--"):
                out_labels.append(_encode_idna_label(low, host))
            else:
                out_labels.append(low)
        else:
            out_labels.append(_encode_idna_label(label, host))

    normalized = ".".join(out_labels)
    ip = parse_ip_literal(normalized)
    if ip is not None:
        return str(unwrap_mapped(ip))
    return normalized


def normalize_pattern(pattern: str) -> str:
    """Normalise a host pattern (exact or ``*.suffix``); raise ``ValueError`` if malformed."""
    p = pattern.strip()
    if not p:
        raise ValueError("Host pattern must not be empty")

    if p.startswith("*."):
        rest = p[2:]
        if not rest or "*" in rest or any(ch in rest for ch in _IPV6_MARKERS):
            raise ValueError(f"Invalid wildcard host pattern: {pattern!r}")
        norm_rest = normalize_host(rest)
        if not norm_rest or parse_ip_literal(norm_rest) is not None:
            raise ValueError(f"Invalid wildcard host pattern: {pattern!r}")
        return f"*.{norm_rest}"

    if "*" in p:
        raise ValueError(f"Wildcard '*' is only permitted as a leading '*.' label: {pattern!r}")

    norm = normalize_host(p)
    if not norm:
        raise ValueError(f"Host pattern must not be empty: {pattern!r}")
    return norm


def host_matches(host: str, patterns: Iterable[str]) -> bool:
    """Return ``True`` if an already-normalised ``host`` matches any normalised pattern."""
    if not host:
        return False
    for pattern in patterns:
        if pattern.startswith("*."):
            suffix = pattern[1:]
            if len(host) > len(suffix) and host.endswith(suffix):
                return True
        elif host == pattern:
            return True
    return False


METADATA_HOSTNAMES: frozenset[str] = frozenset(
    normalize_host(name)
    for name in (
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.azure.internal",
        "metadata.tencentyun.com",
    )
)
