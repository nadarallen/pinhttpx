"""SSRF-safe transports and clients for httpx, sync and async."""

from importlib.metadata import version as _version

from pinhttpx._errors import (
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
from pinhttpx._ip import ip_block_reason, is_public_ip
from pinhttpx._policy import Policy

__version__: str = _version("pinhttpx")

__all__: list[str] = [
    "BlockedAddressError",
    "BlockedHostError",
    "BlockedPortError",
    "BlockedRequestError",
    "BlockedSchemeError",
    "Policy",
    "ResponseTooLargeError",
    "SSRFError",
    "TotalTimeoutError",
    "UnsupportedContentEncodingError",
    "__version__",
    "ip_block_reason",
    "is_public_ip",
]
