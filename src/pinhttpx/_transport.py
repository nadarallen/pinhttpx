"""SSRF-safe httpx transports enforcing per-hop policy, response caps, and deadlines."""

from __future__ import annotations

import ssl
from collections.abc import (
    AsyncGenerator,
    AsyncIterable,
    AsyncIterator,
    Iterable,
    Iterator,
    Mapping,
)
from typing import Any, NoReturn

import anyio
import httpcore
import httpx

from pinhttpx._backend import SafeAsyncNetworkBackend, SafeNetworkBackend
from pinhttpx._deadline import Deadline, resolve_deadline, use_deadline
from pinhttpx._errors import (
    BlockedHostError,
    BlockedPortError,
    BlockedRequestError,
    BlockedSchemeError,
    ResponseTooLargeError,
    SSRFError,
    TotalTimeoutError,
    UnsupportedContentEncodingError,
)
from pinhttpx._policy import Policy
from pinhttpx._resolve import AsyncResolver, Resolver

__all__ = ["SafeAsyncTransport", "SafeTransport"]

_UNSAFE_EXTENSION_KEYS = ("sni_hostname", "target")
_TIMEOUT_KEYS = ("connect", "read", "write", "pool")
_DEFAULT_LIMITS = httpx.Limits(
    max_connections=100,
    max_keepalive_connections=20,
    keepalive_expiry=5.0,
)
# Most-specific subclasses must precede their bases for single-pass lookup.
_HTTPCORE_EXCEPTION_MAP: tuple[tuple[type[Exception], type[httpx.RequestError]], ...] = (
    (httpcore.ConnectTimeout, httpx.ConnectTimeout),
    (httpcore.ReadTimeout, httpx.ReadTimeout),
    (httpcore.WriteTimeout, httpx.WriteTimeout),
    (httpcore.PoolTimeout, httpx.PoolTimeout),
    (httpcore.TimeoutException, httpx.TimeoutException),
    (httpcore.ConnectError, httpx.ConnectError),
    (httpcore.ReadError, httpx.ReadError),
    (httpcore.WriteError, httpx.WriteError),
    (httpcore.NetworkError, httpx.NetworkError),
    (httpcore.ProxyError, httpx.ProxyError),
    (httpcore.UnsupportedProtocol, httpx.UnsupportedProtocol),
    (httpcore.LocalProtocolError, httpx.LocalProtocolError),
    (httpcore.RemoteProtocolError, httpx.RemoteProtocolError),
    (httpcore.ProtocolError, httpx.ProtocolError),
)


def _reraise_mapped(
    exc: BaseException,
    *,
    request: httpx.Request,
    policy: Policy,
    deadline: Deadline,
    deadline_scope: anyio.CancelScope | None = None,
) -> NoReturn:
    if isinstance(exc, SSRFError):
        _attach_request(exc, request)
        raise exc

    if isinstance(
        exc,
        (httpcore.TimeoutException, httpx.TimeoutException, TimeoutError),
    ) and (deadline.expired() or (deadline_scope is not None and deadline_scope.cancelled_caught)):
        timeout_val = deadline.timeout if deadline.timeout is not None else policy.total_timeout
        raise TotalTimeoutError(
            f"total_timeout of {timeout_val}s exceeded",
            timeout=timeout_val,
            request=request,
        ) from exc

    for from_exc, to_exc in _HTTPCORE_EXCEPTION_MAP:
        if isinstance(exc, from_exc):
            raise to_exc(str(exc), request=request) from exc

    if isinstance(exc, httpx.RequestError):
        _attach_request(exc, request)

    raise exc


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
    content: bytes | Iterable[bytes] | AsyncIterable[bytes] | None,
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


def _prepare_hop(
    policy: Policy,
    request: httpx.Request,
    content: bytes | Iterable[bytes] | AsyncIterable[bytes] | None,
) -> tuple[Deadline, httpcore.Request]:
    deadline = resolve_deadline(policy, request.extensions)
    _check_request(policy, request)
    try:
        deadline.check()
    except SSRFError as exc:
        _attach_request(exc, request)
        raise

    core_req = _build_core_request(
        request,
        content,
        _clamp_extensions(request.extensions, deadline),
    )
    return deadline, core_req


def _check_body_size(received: int, limit: int | None, request: httpx.Request) -> None:
    if limit is not None and received > limit:
        raise ResponseTooLargeError(
            f"Response body exceeded max_response_bytes={limit}",
            limit=limit,
            received=received,
            request=request,
        )


def _has_no_body(request: httpx.Request, status: int) -> bool:
    return request.method.upper() == "HEAD" or 100 <= status < 200 or status in (204, 304)


def _response_header_error(
    request: httpx.Request,
    resp: httpcore.Response,
    policy: Policy,
) -> SSRFError | None:
    if _has_no_body(request, resp.status):
        return None

    if policy.max_response_bytes is not None:
        cl_values = [val for name, val in resp.headers if name.lower() == b"content-length"]
        if len(cl_values) == 1:
            raw = cl_values[0].decode("latin-1").strip()
            if raw.isascii() and raw.isdigit():
                length = int(raw)
                if length > policy.max_response_bytes:
                    return ResponseTooLargeError(
                        f"Content-Length {length} exceeds "
                        f"max_response_bytes={policy.max_response_bytes}",
                        limit=policy.max_response_bytes,
                        received=None,
                        request=request,
                    )

    if policy.reject_content_encoding:
        for name, val in resp.headers:
            if name.lower() == b"content-encoding":
                for token in val.decode("latin-1").split(","):
                    encoding = token.strip().lower()
                    if encoding and encoding != "identity":
                        return UnsupportedContentEncodingError(
                            f"Unsupported Content-Encoding {encoding!r}",
                            encoding=encoding,
                            request=request,
                        )

    return None


class _SyncBody(httpx.SyncByteStream):
    def __init__(
        self,
        resp: httpcore.Response,
        *,
        request: httpx.Request,
        policy: Policy,
        deadline: Deadline,
    ) -> None:
        self._resp = resp
        self._request = request
        self._policy = policy
        self._deadline = deadline
        self._closed = False

    def __iter__(self) -> Iterator[bytes]:
        received = 0
        limit = self._policy.max_response_bytes
        stream = self._resp.iter_stream()
        try:
            while True:
                self._deadline.check()
                with use_deadline(self._deadline):
                    try:
                        chunk = next(stream)
                    except StopIteration:
                        break
                received += len(chunk)
                _check_body_size(received, limit, self._request)
                self._deadline.check()
                yield chunk
        except BaseException as exc:
            self.close()
            _reraise_mapped(
                exc,
                request=self._request,
                policy=self._policy,
                deadline=self._deadline,
            )

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._resp.close()


class _AsyncBody(httpx.AsyncByteStream):
    def __init__(
        self,
        resp: httpcore.Response,
        *,
        request: httpx.Request,
        policy: Policy,
        deadline: Deadline,
        gate: anyio.Semaphore | None = None,
    ) -> None:
        self._resp = resp
        self._request = request
        self._policy = policy
        self._deadline = deadline
        self._gate = gate
        self._closed = False
        self._stream: AsyncIterator[bytes] | None = None

    async def __aiter__(self) -> AsyncIterator[bytes]:
        received = 0
        limit = self._policy.max_response_bytes
        stream = self._resp.aiter_stream()
        self._stream = stream
        scope: anyio.CancelScope | None = None
        try:
            while True:
                self._deadline.check()
                with (
                    use_deadline(self._deadline),
                    anyio.fail_after(self._deadline.remaining()) as scope,
                ):
                    try:
                        chunk = await anext(stream)
                    except StopAsyncIteration:
                        self._stream = None
                        break
                scope = None
                received += len(chunk)
                _check_body_size(received, limit, self._request)
                self._deadline.check()
                yield chunk
        except BaseException as exc:
            with anyio.CancelScope(shield=True):
                await self.aclose()
            _reraise_mapped(
                exc,
                request=self._request,
                policy=self._policy,
                deadline=self._deadline,
                deadline_scope=scope,
            )

    async def aclose(self) -> None:
        stream = self._stream
        self._stream = None
        try:
            if isinstance(stream, AsyncGenerator):
                await stream.aclose()
        finally:
            if not self._closed:
                self._closed = True
                try:
                    await self._resp.aclose()
                finally:
                    if self._gate is not None:
                        self._gate.release()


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
        if not isinstance(request.stream, Iterable):
            raise TypeError("Sync request stream must be iterable")

        deadline, core_req = _prepare_hop(self.policy, request, request.stream)
        try:
            with use_deadline(deadline):
                resp = self._pool.handle_request(core_req)
        except BaseException as exc:
            _reraise_mapped(
                exc,
                request=request,
                policy=self.policy,
                deadline=deadline,
            )

        header_err = _response_header_error(request, resp, self.policy)
        if header_err is not None:
            resp.close()
            raise header_err

        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_SyncBody(
                resp,
                request=request,
                policy=self.policy,
                deadline=deadline,
            ),
            extensions=resp.extensions,
        )

    def close(self) -> None:
        self._pool.close()


class SafeAsyncTransport(httpx.AsyncBaseTransport):
    """Async ``httpx.AsyncBaseTransport`` enforcing SSRF policy and wall-clock deadlines."""

    def __init__(
        self,
        policy: Policy | None = None,
        *,
        verify: ssl.SSLContext | bool = True,
        limits: httpx.Limits | None = None,
        resolver: AsyncResolver | None = None,
        network_backend: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self.policy: Policy = policy if policy is not None else Policy()
        effective_limits = _resolve_limits(limits)
        self._gate: anyio.Semaphore | None = (
            anyio.Semaphore(effective_limits.max_connections)
            if effective_limits.max_connections is not None
            else None
        )
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=_resolve_ssl_context(verify),
            max_connections=effective_limits.max_connections,
            max_keepalive_connections=effective_limits.max_keepalive_connections,
            keepalive_expiry=effective_limits.keepalive_expiry,
            http1=True,
            http2=False,
            retries=0,
            network_backend=SafeAsyncNetworkBackend(
                self.policy,
                resolver=resolver,
                inner=network_backend,
            ),
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if not isinstance(request.stream, AsyncIterable):
            raise TypeError("Async request stream must be async-iterable")

        deadline, core_req = _prepare_hop(self.policy, request, request.stream)
        scope: anyio.CancelScope | None = None
        acquired = False
        try:
            with use_deadline(deadline), anyio.fail_after(deadline.remaining()) as scope:
                if self._gate is not None:
                    try:
                        self._gate.acquire_nowait()
                        acquired = True
                    except anyio.WouldBlock:
                        pool_timeout = core_req.extensions.get("timeout", {}).get("pool")
                        with anyio.move_on_after(pool_timeout):
                            await self._gate.acquire()
                            acquired = True
                    if not acquired:
                        raise httpcore.PoolTimeout(
                            "Pool timeout while waiting for a connection slot"
                        )
                resp = await self._pool.handle_async_request(core_req)
        except BaseException as exc:
            if acquired and self._gate is not None:
                self._gate.release()
            _reraise_mapped(
                exc,
                request=request,
                policy=self.policy,
                deadline=deadline,
                deadline_scope=scope,
            )

        header_err = _response_header_error(request, resp, self.policy)
        if header_err is not None:
            try:
                with anyio.CancelScope(shield=True):
                    await resp.aclose()
            finally:
                if acquired and self._gate is not None:
                    self._gate.release()
            raise header_err

        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_AsyncBody(
                resp,
                request=request,
                policy=self.policy,
                deadline=deadline,
                gate=self._gate if acquired else None,
            ),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()
