"""Rebinding-safe httpcore network backends and deadline-enforcing stream wrappers."""

from __future__ import annotations

from collections.abc import Iterable

import httpcore

from pinhttpx._errors import BlockedAddressError
from pinhttpx._ip import IPAddress, coerce_ip, unwrap_mapped
from pinhttpx._policy import Policy

__all__ = ["validate_addresses"]


def validate_addresses(
    host: str,
    addresses: Iterable[str | IPAddress],
    policy: Policy,
) -> list[str]:
    """Classify every address against ``policy`` and return deduplicated dial targets."""
    seen: dict[str, None] = {}
    for raw in addresses:
        try:
            coerced = coerce_ip(raw)
        except ValueError as exc:
            raise BlockedAddressError(host, str(raw), "unparseable address") from exc

        unwrapped = unwrap_mapped(coerced)
        reason = policy.address_denial(unwrapped)
        if reason is not None:
            raise BlockedAddressError(host, str(unwrapped), reason)

        seen.setdefault(str(unwrapped), None)

    if not seen:
        raise httpcore.ConnectError(f"no addresses returned for {host}")

    return list(seen)
