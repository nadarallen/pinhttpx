"""SSRF-safe transports and clients for httpx, sync and async."""

from importlib.metadata import version as _version

from pinhttpx._backend import SafeAsyncNetworkBackend, SafeNetworkBackend
from pinhttpx._client import SafeAsyncClient, SafeClient, safe_client_kwargs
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
from pinhttpx._resolve import AsyncResolver, Resolver
from pinhttpx._transport import SafeAsyncTransport, SafeTransport

__version__: str = _version("pinhttpx")

__all__: list[str] = [
    "AsyncResolver",
    "BlockedAddressError",
    "BlockedHostError",
    "BlockedPortError",
    "BlockedRequestError",
    "BlockedSchemeError",
    "Policy",
    "Resolver",
    "ResponseTooLargeError",
    "SSRFError",
    "SafeAsyncClient",
    "SafeAsyncNetworkBackend",
    "SafeAsyncTransport",
    "SafeClient",
    "SafeNetworkBackend",
    "SafeTransport",
    "TotalTimeoutError",
    "UnsupportedContentEncodingError",
    "__version__",
    "ip_block_reason",
    "is_public_ip",
    "safe_client_kwargs",
]
