"""SSRF-safe httpx transports enforcing per-hop policy, response caps, and deadlines."""

from __future__ import annotations

import ssl
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

import httpcore
import httpx

from pinhttpx._backend import SafeNetworkBackend
from pinhttpx._deadline import Deadline, resolve_deadline, use_deadline
from pinhttpx._errors import (
    BlockedHostError,
    BlockedPortError,
    BlockedRequestError,
    BlockedSchemeError,
    SSRFError,
)
from pinhttpx._policy import Policy
from pinhttpx._resolve import Resolver

__all__ = ["SafeTransport"]

_UNSAFE_EXTENSION_KEYS = ("sni_hostname", "target")
_TIMEOUT_KEYS = ("connect", "read", "write", "pool")
_DEFAULT_LIMITS = httpx.Limits(
    max_connections=100,
    max_keepalive_connections=20,
    keepalive_expiry=5.0,
)


def _resolve_ssl_context(verify: ssl.SSLContext | bool) -> ssl.SSLContext:
    if isinstance(verify, ssl.SSLContext):
        return verify
    return httpx.create_ssl_context(verify=verify, trust_env=False)


def _resolve_limits(limits: httpx.Limits | None) -> httpx.Limits:
    return limits if limits is not None else _DEFAULT_LIMITS


def _attach_request(exc: httpx.RequestError, request: httpx.Request) -> None:
    try:
        _ = exc.request
    except RuntimeError:
        exc.request = request


def _check_request(policy: Policy, request: httpx.Request) -> None:
    if not policy.allow_unsafe_extensions:
        for key in _UNSAFE_EXTENSION_KEYS:
            if key in request.extensions:
                raise BlockedRequestError(
                    f"Request extension {key!r} is not allowed",
                    request=request,
                )

    scheme = request.url.scheme.lower()
    if scheme not in policy.allowed_schemes:
        raise BlockedSchemeError(
            f"Scheme {scheme!r} is not allowed",
            scheme=scheme,
            request=request,
        )

    port = policy.effective_port(scheme, request.url.port)
    if policy.allowed_ports is not None and port not in policy.allowed_ports:
        raise BlockedPortError(
            f"Port {port} is not allowed",
            port=port,
            request=request,
        )

    try:
        host = request.url.raw_host.decode("ascii")
    except UnicodeDecodeError as exc:
        raise BlockedHostError(
            "Host is not valid ASCII",
            host=request.url.host,
            reason="invalid IDNA host",
            request=request,
        ) from exc

    denial = policy.host_denial(host)
    if denial is not None:
        raise BlockedHostError(
            f"Host {host!r} is blocked ({denial})",
            host=host,
            reason=denial,
            request=request,
        )


def _clamp_extensions(extensions: Mapping[str, Any], deadline: Deadline) -> dict[str, Any]:
    copied = dict(extensions)
    raw_timeout = copied.get("timeout")
    if isinstance(raw_timeout, Mapping):
        clamped = {key: deadline.clamp(raw_timeout.get(key)) for key in _TIMEOUT_KEYS}
        for key, val in raw_timeout.items():
            if key not in clamped:
                clamped[key] = deadline.clamp(val)
        copied["timeout"] = clamped
    elif deadline.expires_at is not None:
        rem = deadline.remaining()
        copied["timeout"] = {key: rem for key in _TIMEOUT_KEYS}
    return copied


def _build_core_request(
    request: httpx.Request,
    content: bytes | Iterable[bytes] | None,
    extensions: dict[str, Any],
) -> httpcore.Request:
    return httpcore.Request(
        method=request.method,
        url=httpcore.URL(
            scheme=request.url.raw_scheme,
            host=request.url.raw_host,
            port=request.url.port,
            target=request.url.raw_path,
        ),
        headers=request.headers.raw,
        content=content,
        extensions=extensions,
    )


class _SyncBody(httpx.SyncByteStream):
    def __init__(self, resp: httpcore.Response) -> None:
        self._resp = resp

    def __iter__(self) -> Iterator[bytes]:
        yield from self._resp.iter_stream()

    def close(self) -> None:
        self._resp.close()


class SafeTransport(httpx.BaseTransport):
    """Sync ``httpx.BaseTransport`` enforcing SSRF policy and wall-clock deadlines."""

    def __init__(
        self,
        policy: Policy | None = None,
        *,
        verify: ssl.SSLContext | bool = True,
        limits: httpx.Limits | None = None,
        resolver: Resolver | None = None,
        network_backend: httpcore.NetworkBackend | None = None,
    ) -> None:
        self.policy: Policy = policy if policy is not None else Policy()
        effective_limits = _resolve_limits(limits)
        self._pool = httpcore.ConnectionPool(
            ssl_context=_resolve_ssl_context(verify),
            max_connections=effective_limits.max_connections,
            max_keepalive_connections=effective_limits.max_keepalive_connections,
            keepalive_expiry=effective_limits.keepalive_expiry,
            http1=True,
            http2=False,
            retries=0,
            network_backend=SafeNetworkBackend(
                self.policy,
                resolver=resolver,
                inner=network_backend,
            ),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        deadline = resolve_deadline(self.policy, request.extensions)
        _check_request(self.policy, request)
        try:
            deadline.check()
        except SSRFError as exc:
            _attach_request(exc, request)
            raise

        if not isinstance(request.stream, Iterable):
            raise TypeError("Sync request stream must be iterable")

        core_req = _build_core_request(
            request,
            request.stream,
            _clamp_extensions(request.extensions, deadline),
        )
        try:
            with use_deadline(deadline):
                resp = self._pool.handle_request(core_req)
        except SSRFError as exc:
            _attach_request(exc, request)
            raise

        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_SyncBody(resp),
            extensions=resp.extensions,
        )

    def close(self) -> None:
        self._pool.close()
