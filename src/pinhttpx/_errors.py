"""SSRF and policy exception hierarchy rooted in ``httpx.TransportError``."""

from __future__ import annotations

from typing import Any

import httpx

__all__ = [
    "BlockedAddressError",
    "BlockedHostError",
    "BlockedPortError",
    "BlockedRequestError",
    "BlockedSchemeError",
    "ResponseTooLargeError",
    "SSRFError",
    "TotalTimeoutError",
    "UnsupportedContentEncodingError",
]


class SSRFError(httpx.TransportError):
    """Base exception for every SSRF and transport policy decision."""

    def __reduce__(self) -> tuple[Any, ...]:
        """Rebuild from ``args`` and ``__dict__`` without calling subclass ``__init__``."""
        return (BaseException.__new__, (type(self), *self.args), self.__dict__.copy())


class BlockedSchemeError(SSRFError):
    """Raised when a request URL uses a disallowed scheme."""

    def __init__(
        self,
        message: str,
        *,
        scheme: str,
        request: httpx.Request | None = None,
    ) -> None:
        super().__init__(message, request=request)
        self.scheme = scheme


class BlockedPortError(SSRFError):
    """Raised when a request targets a disallowed port."""

    def __init__(
        self,
        message: str,
        *,
        port: int,
        request: httpx.Request | None = None,
    ) -> None:
        super().__init__(message, request=request)
        self.port = port


class BlockedHostError(SSRFError):
    """Raised when a request hostname is denied by policy or cannot be parsed."""

    def __init__(
        self,
        message: str,
        *,
        host: str,
        reason: str,
        request: httpx.Request | None = None,
    ) -> None:
        super().__init__(message, request=request)
        self.host = host
        self.reason = reason


class BlockedAddressError(SSRFError):
    """Raised when a literal or resolved IP address is blocked by policy."""

    def __init__(
        self,
        host: str,
        address: str,
        reason: str,
        *,
        request: httpx.Request | None = None,
    ) -> None:
        message = f"{host!r} resolves to {address}, which is blocked ({reason})"
        super().__init__(message, request=request)
        self.host = host
        self.address = address
        self.reason = reason


class BlockedRequestError(SSRFError):
    """Raised when a request or connection attempt violates policy (e.g. unsafe extensions)."""


class ResponseTooLargeError(SSRFError):
    """Raised when a response exceeds ``max_response_bytes``."""

    def __init__(
        self,
        message: str,
        *,
        limit: int,
        received: int | None,
        request: httpx.Request | None = None,
    ) -> None:
        super().__init__(message, request=request)
        self.limit = limit
        self.received = received


class UnsupportedContentEncodingError(SSRFError):
    """Raised when a response uses a disallowed ``Content-Encoding``."""

    def __init__(
        self,
        message: str,
        *,
        encoding: str,
        request: httpx.Request | None = None,
    ) -> None:
        super().__init__(message, request=request)
        self.encoding = encoding


class TotalTimeoutError(SSRFError, httpx.TimeoutException):
    """Raised when the wall-clock ``total_timeout`` deadline for a request expires."""

    def __init__(
        self,
        message: str,
        *,
        timeout: float | None,
        request: httpx.Request | None = None,
    ) -> None:
        super().__init__(message, request=request)
        self.timeout = timeout
