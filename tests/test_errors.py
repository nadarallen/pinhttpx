from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from pinhttpx import (
    BlockedAddressError,
    BlockedHostError,
    BlockedPortError,
    BlockedRequestError,
    BlockedSchemeError,
    ResponseTooLargeError,
    SSRFError,
    TotalTimeoutError,
    UnsupportedContentEncodingError,
)

ALL_ERROR_CLASSES: tuple[type[SSRFError], ...] = (
    SSRFError,
    BlockedSchemeError,
    BlockedPortError,
    BlockedHostError,
    BlockedAddressError,
    BlockedRequestError,
    ResponseTooLargeError,
    UnsupportedContentEncodingError,
    TotalTimeoutError,
)


def _make_error(cls: type[SSRFError], *, request: httpx.Request | None = None) -> SSRFError:
    if cls is SSRFError:
        return SSRFError("policy error", request=request)
    if cls is BlockedSchemeError:
        return BlockedSchemeError("bad scheme", scheme="file", request=request)
    if cls is BlockedPortError:
        return BlockedPortError("bad port", port=22, request=request)
    if cls is BlockedHostError:
        return BlockedHostError(
            "bad host",
            host="metadata.google.internal",
            reason="cloud metadata hostname",
            request=request,
        )
    if cls is BlockedAddressError:
        return BlockedAddressError(
            "victim.test",
            "127.0.0.1",
            "loopback",
            request=request,
        )
    if cls is BlockedRequestError:
        return BlockedRequestError("unix sockets are not permitted", request=request)
    if cls is ResponseTooLargeError:
        return ResponseTooLargeError("too large", limit=1024, received=2048, request=request)
    if cls is UnsupportedContentEncodingError:
        return UnsupportedContentEncodingError("compressed", encoding="gzip", request=request)
    if cls is TotalTimeoutError:
        return TotalTimeoutError("timed out", timeout=30.0, request=request)
    raise AssertionError(f"Unhandled error class: {cls!r}")


@pytest.mark.parametrize(
    "cls",
    [pytest.param(cls, id=cls.__name__) for cls in ALL_ERROR_CLASSES],
)
def test_all_errors_subclass_ssrf_error(cls: type[SSRFError]) -> None:
    """FR-12"""
    assert issubclass(cls, SSRFError)
    assert issubclass(cls, httpx.TransportError)


def test_ssrf_error_is_httpx_http_error() -> None:
    """FR-12"""
    with pytest.raises(httpx.HTTPError):
        raise SSRFError("blocked")


def test_total_timeout_is_httpx_timeout() -> None:
    """FR-12 / FR-17"""
    assert issubclass(TotalTimeoutError, httpx.TimeoutException)
    mro = TotalTimeoutError.__mro__
    assert mro.index(SSRFError) < mro.index(httpx.TimeoutException)

    with pytest.raises(httpx.TimeoutException):
        raise TotalTimeoutError("total_timeout of 1.0s exceeded", timeout=1.0)


def test_blocked_address_error_attributes() -> None:
    """FR-12"""
    err = BlockedAddressError("victim.test", "169.254.169.254", "cloud metadata endpoint")
    assert err.host == "victim.test"
    assert err.address == "169.254.169.254"
    assert err.reason == "cloud metadata endpoint"
    text = str(err)
    assert "victim.test" in text
    assert "169.254.169.254" in text
    assert "cloud metadata endpoint" in text
    assert text == (
        "'victim.test' resolves to 169.254.169.254, which is blocked (cloud metadata endpoint)"
    )


@pytest.mark.parametrize(
    ("factory", "expected"),
    [
        pytest.param(
            lambda: SSRFError("policy error"),
            {},
            id="SSRFError",
        ),
        pytest.param(
            lambda: BlockedSchemeError("scheme blocked", scheme="gopher"),
            {"scheme": "gopher"},
            id="BlockedSchemeError",
        ),
        pytest.param(
            lambda: BlockedPortError("port blocked", port=6379),
            {"port": 6379},
            id="BlockedPortError",
        ),
        pytest.param(
            lambda: BlockedHostError(
                "host blocked", host="metadata", reason="cloud metadata hostname"
            ),
            {"host": "metadata", "reason": "cloud metadata hostname"},
            id="BlockedHostError",
        ),
        pytest.param(
            lambda: BlockedAddressError("evil.test", "10.0.0.1", "private network"),
            {"host": "evil.test", "address": "10.0.0.1", "reason": "private network"},
            id="BlockedAddressError",
        ),
        pytest.param(
            lambda: BlockedRequestError("unsafe extension"),
            {},
            id="BlockedRequestError",
        ),
        pytest.param(
            lambda: ResponseTooLargeError("too large", limit=1000, received=1500),
            {"limit": 1000, "received": 1500},
            id="ResponseTooLargeError-streamed",
        ),
        pytest.param(
            lambda: ResponseTooLargeError("too large", limit=1000, received=None),
            {"limit": 1000, "received": None},
            id="ResponseTooLargeError-content-length",
        ),
        pytest.param(
            lambda: UnsupportedContentEncodingError("bad encoding", encoding="br"),
            {"encoding": "br"},
            id="UnsupportedContentEncodingError",
        ),
        pytest.param(
            lambda: TotalTimeoutError("timed out", timeout=5.0),
            {"timeout": 5.0},
            id="TotalTimeoutError-bounded",
        ),
        pytest.param(
            lambda: TotalTimeoutError("timed out", timeout=None),
            {"timeout": None},
            id="TotalTimeoutError-none",
        ),
    ],
)
def test_error_attributes_roundtrip(
    factory: Callable[[], SSRFError],
    expected: dict[str, Any],
) -> None:
    """FR-12"""
    err = factory()
    for attr, value in expected.items():
        assert getattr(err, attr) == value


@pytest.mark.parametrize(
    "cls",
    [pytest.param(cls, id=cls.__name__) for cls in ALL_ERROR_CLASSES],
)
def test_request_attribute_settable(cls: type[SSRFError]) -> None:
    """FR-12"""
    req = httpx.Request("GET", "https://example.com/")
    with_req = _make_error(cls, request=req)
    assert with_req.request is req

    without_req = _make_error(cls)
    with pytest.raises(RuntimeError):
        _ = without_req.request

    without_req.request = req
    assert without_req.request is req
