"""SSRF-safe transports and clients for httpx, sync and async."""

from importlib.metadata import version as _version

__version__: str = _version("pinhttpx")

__all__: list[str] = [
    "__version__",
]
