from __future__ import annotations

import httpcore
import pytest

from pinhttpx import BlockedAddressError, Policy
from pinhttpx._backend import validate_addresses


def test_validate_all_public_ok() -> None:
    """FR-05"""
    result = validate_addresses(
        "example.test",
        ["93.184.216.34", "2606:2800:220:1::"],
        Policy(),
    )
    assert result == ["93.184.216.34", "2606:2800:220:1::"]


def test_validate_rejects_mixed_answer() -> None:
    """FR-05 / T8"""
    with pytest.raises(BlockedAddressError) as exc_info:
        validate_addresses(
            "mixed.test",
            ["93.184.216.34", "10.0.0.1"],
            Policy(),
        )
    assert exc_info.value.address == "10.0.0.1"
    assert exc_info.value.host == "mixed.test"


def test_validate_rejects_mapped_private() -> None:
    """FR-02 / FR-05"""
    with pytest.raises(BlockedAddressError):
        validate_addresses("mapped.test", ["::ffff:127.0.0.1"], Policy())


def test_validate_dedupes_preserving_order() -> None:
    """FR-05"""
    result = validate_addresses(
        "dup.test",
        [
            "93.184.216.34",
            "2606:2800:220:1::",
            "93.184.216.34",
            "::ffff:93.184.216.34",
        ],
        Policy(),
    )
    assert result == ["93.184.216.34", "2606:2800:220:1::"]


def test_validate_unparseable() -> None:
    """FR-05"""
    with pytest.raises(BlockedAddressError) as exc_info:
        validate_addresses("bad.test", ["not-an-ip"], Policy())
    assert exc_info.value.reason == "unparseable address"
    assert exc_info.value.address == "not-an-ip"


def test_validate_empty_is_connect_error() -> None:
    """FR-05"""
    with pytest.raises(httpcore.ConnectError, match="no addresses"):
        validate_addresses("empty.test", [], Policy())


def test_validate_unwraps_mapped_public() -> None:
    """FR-02 / FR-05"""
    result = validate_addresses("mapped-pub.test", ["::ffff:8.8.8.8"], Policy())
    assert result == ["8.8.8.8"]
