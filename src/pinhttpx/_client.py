"""SSRF-safe httpx clients and helper kwargs."""

from __future__ import annotations

import ssl
from typing import Any

import httpx

from pinhttpx._deadline import DEADLINE_EXTENSION, Deadline, use_deadline
from pinhttpx._policy import Policy
from pinhttpx._resolve import AsyncResolver, Resolver
from pinhttpx._transport import SafeAsyncTransport, SafeTransport

__all__ = ["SafeAsyncClient", "SafeClient", "safe_client_kwargs"]

_FORBIDDEN_KWARGS = ("transport", "mounts", "proxy", "proxies", "app")


def _prepare_client_kwargs(policy: Policy, kwargs: dict[str, Any]) -> dict[str, Any]:
    for key in _FORBIDDEN_KWARGS:
        if key in kwargs:
            raise TypeError(f"{key!r} is not supported by pinhttpx clients")

    prepared = dict(kwargs)
    if "http2" in prepared and prepared.pop("http2"):
        raise TypeError("http2=True is not supported; pinhttpx only supports HTTP/1.1")
    if "trust_env" in prepared and prepared.pop("trust_env"):
        raise TypeError("trust_env=True is not supported; environment config is disabled")

    prepared["trust_env"] = False
    prepared.setdefault("follow_redirects", False)
    prepared.setdefault("max_redirects", policy.max_redirects)
    prepared.setdefault("timeout", httpx.Timeout(10.0))
    return prepared


def _merge_default_headers(policy: Policy, headers: Any) -> httpx.Headers:
    merged = httpx.Headers(headers)
    if policy.reject_content_encoding and "accept-encoding" not in merged:
        merged["Accept-Encoding"] = "identity"
    return merged


def _set_client_headers(
    client_cls: type[httpx.Client] | type[httpx.AsyncClient],
    instance: httpx.Client | httpx.AsyncClient,
    policy: Policy,
    value: Any,
) -> None:
    merged = _merge_default_headers(policy, value)
    fset = getattr(client_cls.headers, "fset", None)
    if fset is not None:
        fset(instance, merged)


def safe_client_kwargs(policy: Policy) -> dict[str, Any]:
    """Return recommended kwargs for ``httpx.Client(transport=SafeTransport(policy), ...)``."""
    headers = {"Accept-Encoding": "identity"} if policy.reject_content_encoding else {}
    return {
        "headers": headers,
        "max_redirects": policy.max_redirects,
        "trust_env": False,
        "follow_redirects": False,
    }


class SafeClient(httpx.Client):
    """Sync ``httpx.Client`` wired with ``SafeTransport`` and SSRF-safe defaults."""

    policy: Policy

    def __init__(
        self,
        policy: Policy | None = None,
        *,
        resolver: Resolver | None = None,
        verify: ssl.SSLContext | bool = True,
        limits: httpx.Limits | None = None,
        **kwargs: Any,
    ) -> None:
        self.policy = policy if policy is not None else Policy()
        prepared = _prepare_client_kwargs(self.policy, kwargs)
        transport = SafeTransport(
            self.policy,
            verify=verify,
            limits=limits,
            resolver=resolver,
        )
        super().__init__(transport=transport, **prepared)

    @property
    def headers(self) -> httpx.Headers:
        """Default headers sent on requests from this client."""
        return super().headers

    @headers.setter
    def headers(self, value: Any) -> None:
        _set_client_headers(httpx.Client, self, self.policy, value)

    def send(
        self,
        request: httpx.Request,
        *,
        stream: bool = False,
        **kwargs: Any,
    ) -> httpx.Response:
        """Send ``request`` under a fresh wall-clock ``Deadline`` spanning all hops."""
        deadline = Deadline.start(self.policy.total_timeout)
        if stream:
            request.extensions[DEADLINE_EXTENSION] = deadline
        with use_deadline(deadline):
            return super().send(request, stream=stream, **kwargs)


class SafeAsyncClient(httpx.AsyncClient):
    """Async ``httpx.AsyncClient`` wired with ``SafeAsyncTransport`` and SSRF-safe defaults."""

    policy: Policy

    def __init__(
        self,
        policy: Policy | None = None,
        *,
        resolver: AsyncResolver | None = None,
        verify: ssl.SSLContext | bool = True,
        limits: httpx.Limits | None = None,
        **kwargs: Any,
    ) -> None:
        self.policy = policy if policy is not None else Policy()
        prepared = _prepare_client_kwargs(self.policy, kwargs)
        transport = SafeAsyncTransport(
            self.policy,
            verify=verify,
            limits=limits,
            resolver=resolver,
        )
        super().__init__(transport=transport, **prepared)

    @property
    def headers(self) -> httpx.Headers:
        """Default headers sent on requests from this client."""
        return super().headers

    @headers.setter
    def headers(self, value: Any) -> None:
        _set_client_headers(httpx.AsyncClient, self, self.policy, value)

    async def send(
        self,
        request: httpx.Request,
        *,
        stream: bool = False,
        **kwargs: Any,
    ) -> httpx.Response:
        """Send ``request`` under a fresh wall-clock ``Deadline`` spanning all hops."""
        deadline = Deadline.start(self.policy.total_timeout)
        if stream:
            request.extensions[DEADLINE_EXTENSION] = deadline
        with use_deadline(deadline):
            return await super().send(request, stream=stream, **kwargs)
