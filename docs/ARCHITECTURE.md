# Architecture — pinhttpx

This is the design to be built. The binding decision is
[ADR 0001](decisions/0001-rebinding-safe-connection.md). The threat model is [THREAT_MODEL.md](THREAT_MODEL.md),
and the build order is [plans/IMPLEMENTATION_PLAN.md](plans/IMPLEMENTATION_PLAN.md). If this file and the
plan disagree on a signature, this file wins. Fix the plan in the same change.

## 1. Overview

pinhttpx is a library, with no service and no CLI. It sits between httpx and the operating system's sockets:

```
user code
  │  SafeClient.get(url)                         (httpx.Client subclass)
  ▼
httpx.Client  ── builds Request, follows redirects; every hop goes through the transport
  │
  ▼
SafeTransport.handle_request(request)            [per-hop choke point]
  │  1. deadline = current or new                 (_deadline)
  │  2. check scheme, port, host, extensions      (_policy, _hosts)
  │  3. clamp httpcore timeouts to the deadline
  ▼
httpcore.ConnectionPool(network_backend=SafeNetworkBackend)   (public httpcore API)
  │  new connection needed → backend.connect_tcp(host="example.com", port=443, ...)
  ▼
SafeNetworkBackend.connect_tcp                   [rebinding choke point]
  │  4. IP literal? parse it (all legacy notations), with no DNS
  │     otherwise resolve ONCE (bounded by connect timeout and the deadline)   (_resolve)
  │  5. classify EVERY answer; any bad answer rejects the whole set            (_ip)
  │  6. dial the validated IP literal through the stock httpcore backend
  │  7. wrap the stream in DeadlineStream (clamps each read and write to the deadline)
  ▼
httpcore: start_tls(server_hostname=<original hostname>) → h11 request and response
  ▲
SafeTransport: 8. check status, Content-Length and Content-Encoding
               9. wrap the body: count bytes, re-check the deadline on each chunk
```

Two choke points carry the design:

- **The transport** sees every request and every redirect hop. That is where URL-level policy lives:
  scheme, port, host lists and extensions.
- **The network backend** is the only code that turns a hostname into a socket. Resolution, validation and
  dialing happen in one function call, so there is no second lookup an attacker could rebind.

httpcore keeps the hostname in the connection origin and passes it to `start_tls`, so the Host header, SNI
and certificate hostname verification are unchanged even though the socket was opened to an IP literal.

## 2. Modules

| Module | Responsibility | Depends on | I/O |
|---|---|---|---|
| `pinhttpx/__init__.py` | Public re-exports, `__version__`, `__all__` | all | none |
| `pinhttpx/_errors.py` | Exception hierarchy | httpx | none |
| `pinhttpx/_ip.py` | Range tables, metadata networks, embedded-IPv4 extraction, `ip_block_reason`, `is_public_ip`, `parse_ip_literal` | stdlib `ipaddress` | none (pure) |
| `pinhttpx/_hosts.py` | Host normalisation (IDNA A-labels), pattern normalisation, wildcard matching, metadata hostnames | idna | none (pure) |
| `pinhttpx/_policy.py` | Frozen `Policy`: validation, `host_denial`, `address_denial`, `effective_port` | `_ip`, `_hosts` | none (pure) |
| `pinhttpx/_deadline.py` | `Deadline` value, the context variable that carries it, `use_deadline()` | `_errors` | clock only |
| `pinhttpx/_resolve.py` | `Resolver` / `AsyncResolver` types; default resolvers with a bounded wait | anyio, socket | DNS |
| `pinhttpx/_backend.py` | `validate_addresses`, `DeadlineStream` / `AsyncDeadlineStream`, `SafeNetworkBackend`, `SafeAsyncNetworkBackend` | httpcore, `_ip`, `_policy`, `_resolve`, `_deadline` | sockets |
| `pinhttpx/_transport.py` | `SafeTransport`, `SafeAsyncTransport`: per-hop checks, timeout clamping, response checks, body budget, exception mapping | httpx, httpcore, `_backend` | via pool |
| `pinhttpx/_client.py` | `SafeClient`, `SafeAsyncClient`, `safe_client_kwargs` | httpx, `_transport` | via transport |

Import direction is strictly downwards in this table: no module imports one listed below it. `_ip`,
`_hosts` and `_policy` are pure and get most of the unit tests.

## 3. Public API contract

Everything listed here is exported from `pinhttpx` and appears in `__all__`. Anything else is private.

### 3.1 Policy

```python
@dataclass(frozen=True, slots=True, init=False)
class Policy:
    allowed_schemes: frozenset[str]            # default {"http", "https"}; lower-cased; non-empty
    allowed_ports: frozenset[int] | None       # default {80, 443}; None = any port; each in 1..65535
    allowed_hosts: tuple[str, ...]             # default (); normalised patterns; non-empty = allowlist mode
    blocked_hosts: tuple[str, ...]             # default (); normalised patterns
    allow_networks: tuple[IPNetwork, ...]      # default (); exemptions from the non-public table
    block_networks: tuple[IPNetwork, ...]      # default (); always win over allow_networks
    max_response_bytes: int | None             # default 10 MiB; None = unlimited; > 0
    max_redirects: int                         # default 5; >= 0
    total_timeout: float | None                # default 30.0; None = no deadline; > 0
    reject_content_encoding: bool              # default True
    allow_unsafe_extensions: bool              # default False (FR-19)

    def __init__(self, *, allowed_schemes: Iterable[str] = ("http", "https"),
                 allowed_ports: Iterable[int] | None = (80, 443),
                 allowed_hosts: Iterable[str] = (), blocked_hosts: Iterable[str] = (),
                 allow_networks: Iterable[str | IPNetwork] = (),
                 block_networks: Iterable[str | IPNetwork] = (),
                 max_response_bytes: int | None = 10 * 1024 * 1024, max_redirects: int = 5,
                 total_timeout: float | None = 30.0, reject_content_encoding: bool = True,
                 allow_unsafe_extensions: bool = False) -> None: ...

    def host_denial(self, host: str) -> str | None: ...        # reason, or None if allowed
    def address_denial(self, ip: str | IPAddress) -> str | None: ...
    def effective_port(self, scheme: str, port: int | None) -> int: ...
```

Validation raises `ValueError` with a message that names the field. Invalid inputs include an empty scheme set,
a port outside 1..65535, a non-positive size or timeout, a negative `max_redirects`, a malformed CIDR, a
malformed host pattern (for example `*`, `*.`, `a..b`, or a `*` that is not the leading label), and a
`bool` passed where an `int` is expected.

### 3.2 Classification helpers

```python
def ip_block_reason(ip: str | IPAddress, *, allow_networks: Iterable[IPNetwork] = (),
                    block_networks: Iterable[IPNetwork] = ()) -> str | None: ...
def is_public_ip(ip: str | IPAddress) -> bool: ...   # == ip_block_reason(ip) is None
```

`ip_block_reason` raises `ValueError` for a string that is not an IP address. Zone IDs (`fe80::1%eth0`) are
stripped before classification.

### 3.3 Network backends

```python
Resolver = Callable[[str, int], Sequence[str]]
AsyncResolver = Callable[[str, int], Awaitable[Sequence[str]]]

class SafeNetworkBackend(httpcore.NetworkBackend):
    def __init__(self, policy: Policy, resolver: Resolver | None = None,
                 inner: httpcore.NetworkBackend | None = None) -> None: ...
class SafeAsyncNetworkBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, policy: Policy, resolver: AsyncResolver | None = None,
                 inner: httpcore.AsyncNetworkBackend | None = None) -> None: ...
```

`inner` exists for tests, so they can inject a recording or fake backend. `connect_unix_socket` always raises
`BlockedRequestError`.

### 3.4 Transports

```python
class SafeTransport(httpx.BaseTransport):
    def __init__(self, policy: Policy | None = None, *, verify: ssl.SSLContext | bool = True,
                 limits: httpx.Limits | None = None, resolver: Resolver | None = None,
                 network_backend: httpcore.NetworkBackend | None = None) -> None: ...
    policy: Policy
class SafeAsyncTransport(httpx.AsyncBaseTransport): ...   # same, async types
```

The transports are HTTP/1.1 only, with no proxies and `retries=0`.

### 3.5 Clients

```python
class SafeClient(httpx.Client):
    def __init__(self, policy: Policy | None = None, *, resolver: Resolver | None = None,
                 verify: ssl.SSLContext | bool = True, limits: httpx.Limits | None = None,
                 **kwargs: Any) -> None: ...
    policy: Policy
class SafeAsyncClient(httpx.AsyncClient): ...             # same, async types

def safe_client_kwargs(policy: Policy) -> dict[str, Any]: ...
```

Client defaults: `follow_redirects=False`, `max_redirects=policy.max_redirects`,
`timeout=httpx.Timeout(10.0)`, `trust_env=False`, and `Accept-Encoding: identity` when
`policy.reject_content_encoding` is set. A caller's explicit `Accept-Encoding` is kept.

These keyword arguments are refused with `TypeError`: `transport`, `mounts`, `proxy`, `proxies`, `app`,
`cert`, `http1=False`, `http2=True` and `trust_env=True` (`cert` and `http1=False` are refused because
`httpx` would silently ignore them when a custom `transport` is supplied). `http1=True`, `http2=False`
and `trust_env=False` are accepted as no-ops.

`SafeClient.send()` and `SafeAsyncClient.send()` are overridden only to open a fresh deadline scope around
the parent `send` (see section 5).

`safe_client_kwargs(policy)` returns `{"headers": {...}, "max_redirects": ..., "trust_env": False,
"follow_redirects": False}` for use with `httpx.Client(transport=SafeTransport(policy), **kwargs)`.

### 3.6 Version

`__version__: str` is read from package metadata. It must not be hard-coded twice.

## 4. Policy model

### 4.1 Request-level checks (transport, every hop)

The checks run in this order, and the first failure raises:

1. **Extensions.** If `allow_unsafe_extensions` is false and `request.extensions` contains `sni_hostname` or
   `target`, raise `BlockedRequestError`.
2. **Scheme.** If `url.scheme.lower()` is not in `allowed_schemes`, raise `BlockedSchemeError`.
3. **Port.** `effective_port(scheme, url.port)`. If it is not in `allowed_ports`, raise `BlockedPortError`.
4. **Host.** `policy.host_denial(url.raw_host.decode("ascii"))`. Always use `raw_host`, which is
   punycode for every label; `url.host` decodes only some labels. If the result is not `None`, raise
   `BlockedHostError`.

`host_denial(host)`:
1. `h = normalize_host(host)`: strip whitespace, lower-case, strip one trailing dot, reject `%` outside
   an IPv6 zone ID, IDNA-encode (UTS #46) every non-ASCII label, and canonicalise IP literals to
   `str(unwrap_mapped(ip))` (unwrapping IPv4-mapped addresses to IPv4 and stripping IPv6 brackets and
   zone IDs; numeric-looking hosts that fail to parse raise `ValueError`).
   If normalisation raises `ValueError` (invalid IDNA or malformed IP literal), return `"invalid IDNA host"`.
   This fails closed.
2. If `h` is empty, return `"empty host"`.
3. If `h` is in `METADATA_HOSTNAMES` (stored normalised), return `"cloud metadata hostname"`.
4. If `h` matches `blocked_hosts`, return `"host is in blocked_hosts"`.
5. If `allowed_hosts` is non-empty and `h` matches none of them, return `"host is not in allowed_hosts"`.

Patterns go through the same normalisation at `Policy` construction; wildcard patterns reject IP-like
(all-numeric) suffixes. `*.example.com` matches `a.example.com` and `a.b.example.com`, but not
`example.com` itself. Matching is exact label comparison on A-labels.

### 4.2 Address-level checks (backend, every new connection)

`ip_block_reason(ip, allow_networks, block_networks)` uses this precedence:

1. Unwrap IPv4-mapped `::ffff:a.b.c.d` to the IPv4 address.
2. If the address is in a **metadata network**, return `"cloud metadata endpoint"`. This cannot be overridden.
3. If the address is in `block_networks`, return `"in blocked network <net>"`.
4. If the address is IPv6, compute `embedded_ipv4(addr)` (section 4.3). For each embedded address, recurse
   through steps 2 to 7. If any embedded address is blocked, return `"embeds <v4>: <reason>"`. This step
   runs **before** `allow_networks`, so allowing a translation prefix never unlocks what it translates to.
5. If the address is in `allow_networks`, return `None` (allowed).
6. If the address is in the built-in table, return the table's reason.
7. If `not addr.is_global`, return `"not globally routable"`. This is the fail-closed second filter.
8. Otherwise return `None`.

Metadata networks: `169.254.0.0/16`, `168.63.129.16/32`, `100.100.100.200/32`, `192.0.0.192/32`,
`fd00:ec2::/32`, `fd20:ce::254/128`, `fd00:c1::a9fe:a9fe/128`. Metadata hostnames: `metadata.google.internal`,
`metadata.goog`, `metadata`, `instance-data`, `instance-data.ec2.internal`, `metadata.azure.internal`,
`metadata.tencentyun.com`.

### 4.3 Embedded IPv4 extraction

| Outer range | Embedded IPv4 reading(s) |
|---|---|
| `64:ff9b::/96` (NAT64 well-known) | low 32 bits |
| `64:ff9b:1::/48` (local-use NAT64) | RFC 6052 /48 (bytes 6, 7, 9, 10), /56 (bytes 7, 9, 10, 11), /64 (bytes 9–12) **and** /96 (low 32 bits) |
| `2002::/16` (6to4) | bits 16–47 |
| `2001::/32` (Teredo) | server, bits 32–63, **and** client, the low 32 bits XOR `0xffffffff` |
| `::/96` (IPv4-compatible, excluding `::` and `::1`), `::ffff:0:0:0/96` (SIIT) | low 32 bits |

`embedded_ipv4(ip: IPv6Address) -> tuple[IPv4Address, ...]` returns an empty tuple for any other address.
Per RFC 4291, `::` and `::1` are excluded from `::/96` IPv4-compatible extraction so allowing `::/96`
exempts the address itself without reinterpreting `::1` as `0.0.0.1`.

### 4.4 IP literal parsing

`parse_ip_literal(host) -> IPAddress | None` returns `None` for a non-numeric hostname. It returns the address
for an IPv6 literal (with or without brackets, zone ID stripped) or a legacy IPv4 form: 1 to 4 parts, each
decimal, `0x` hex or leading-`0` octal, with the last part filling the remaining bytes. It raises
`ValueError` for an all-numeric host that is not a valid address: a part overflow, more than 4 parts, or an
empty part. The backend dials the address this function computed, so no parser differential can arise with
`inet_aton`.

## 5. Deadline model (wall-clock `total_timeout`)

One **logical request** is a single `client.send()`, including every redirect hop and the body read. It has
one `Deadline`.

```python
@dataclass(frozen=True, slots=True)
class Deadline:
    expires_at: float | None              # time.monotonic() value; None = unbounded
    timeout: float | None                 # the configured total, for error messages
    @classmethod
    def start(cls, timeout: float | None) -> Deadline: ...
    def remaining(self) -> float | None: ...      # never negative; None if unbounded
    def expired(self) -> bool: ...
    def clamp(self, timeout: float | None) -> float | None: ...   # min(timeout, remaining)
    def check(self) -> None: ...                  # raises TotalTimeoutError if expired

def current_deadline() -> Deadline | None: ...
@contextmanager
def use_deadline(d: Deadline | None) -> Iterator[None]: ...       # sets and resets the ContextVar
DEADLINE_EXTENSION = "pinhttpx.deadline"
```

How the deadline is found:

1. `SafeClient.send` and `SafeAsyncClient.send` wrap the parent `send` in
   `use_deadline(Deadline.start(policy.total_timeout))`. Every hop then sees the same deadline, and each
   new `send` call starts a fresh one.
2. The transport takes `current_deadline()`. If there is none, as when a plain `httpx.Client` wraps
   `SafeTransport`, it takes `request.extensions[DEADLINE_EXTENSION]`. If that is missing too, it creates a
   deadline and stores it there. httpx passes `request.extensions` on to redirect requests, so the whole
   chain shares it.

Where the deadline is enforced:

- **Before each hop:** `deadline.check()`. Then copy `extensions["timeout"]` and clamp `connect`, `read`,
  `write` and `pool` to `remaining()`.
- **DNS:** the sync default resolver runs `getaddrinfo` on a small module-level thread pool and waits
  `deadline.clamp(connect_timeout)`. The worker thread may outlive the wait; the caller does not. The async
  resolver runs under `anyio.fail_after(deadline.clamp(connect_timeout))`.
- **Connect loop:** `deadline.check()` before each address. Each attempt uses
  `deadline.clamp(connect_timeout)`.
- **Header phase and body:** the backend wraps every stream it returns, and every stream returned by
  `start_tls`, in `DeadlineStream`. Each `read` and `write` re-reads `current_deadline()`, checks it, and
  clamps the timeout. A server that drips one header byte at a time therefore cannot outlast the deadline.
- **Body iteration:** the response stream wrapper enters `use_deadline(deadline)` around each inner chunk
  read, so the context variable is right even when the caller streams the body later, in another frame.
- **Async:** `handle_async_request` additionally runs under `anyio.fail_after(remaining)`. When
  `max_connections` is set, `SafeAsyncTransport` gates `handle_async_request` with an
  `anyio.Semaphore(max_connections)` before entering `httpcore.AsyncConnectionPool`, holding the slot until
  the response closes (or on error/cancellation). Waiting on the gate is bounded by the clamped
  `timeout.pool` and counts against `total_timeout`. This prevents httpcore's internal pool semaphore from
  leaking slots when `anyio.fail_after` cancels a waiting request (httpcore issue 1093).
- **Mapping:** any httpcore or httpx timeout, `TimeoutError` or anyio cancellation-by-deadline that happens
  while `deadline.expired()` is true becomes `TotalTimeoutError`. A timeout before the deadline keeps its
  normal httpx type (`ConnectTimeout`, `ReadTimeout`, ...).

Pooled connections are shared across logical requests. That is safe because `DeadlineStream` reads the
deadline from the context at call time and never stores it.

## 6. Response checks (transport)

1. A response "has no body" when `request.method == "HEAD"`, or the status is 1xx, 204 or 304.
2. If the response has a body, `max_response_bytes` is set, and `Content-Length` parses as an int larger than
   the cap, close the response and raise `ResponseTooLargeError`. Several Content-Length values, or one
   that is not an integer, are left to h11. Any `Content-Length` on a no-body response is ignored.
3. If `reject_content_encoding` is set and the response has a body, parse `Content-Encoding` as a
   comma-separated list. Tokens are stripped and lower-cased, and `identity` and empty tokens are ignored.
   Any other token closes the response and raises `UnsupportedContentEncodingError`.
4. The body is wrapped in `_SyncBody` or `_AsyncBody`, which counts raw bytes per chunk, raises
   `ResponseTooLargeError` as soon as the running total exceeds the cap, and checks the deadline on every
   chunk. Aborting closes the httpcore response, so the connection is released or discarded and the pool
   stays usable.

## 7. Error types

```
httpx.TransportError
└── SSRFError                              base for every policy decision
    ├── BlockedSchemeError                 .scheme
    ├── BlockedPortError                   .port
    ├── BlockedHostError                   .host, .reason
    ├── BlockedAddressError                .host, .address, .reason
    ├── BlockedRequestError                unsafe extension, unix socket
    ├── ResponseTooLargeError              .limit, .received (None if decided by Content-Length)
    ├── UnsupportedContentEncodingError    .encoding
    └── TotalTimeoutError                  .timeout; ALSO subclasses httpx.TimeoutException
```

- Every error raised from the transport has `.request` set to the httpx request of the hop that failed.
- httpcore exceptions are translated to their httpx equivalents through an explicit table, most specific
  first. Our own `SSRFError` subclasses pass through httpcore untouched, because httpcore retries only
  `ConnectError` and `ConnectTimeout`, and `retries=0` anyway.
- `str(BlockedAddressError)` contains the resolved IP. The docs warn applications not to echo it to
  untrusted users.

## 8. Dependencies

| Dependency | Bound | Why |
|---|---|---|
| `httpx` | `>=0.28,<1` | The library being protected; `BaseTransport` and `Client` are its public API |
| `httpcore` | `>=1.0.5,<2` | Imported directly (`ConnectionPool(network_backend=...)`, `NetworkBackend`). ADR 0001 relies on 1.0.x behaviour, so it is declared explicitly |
| `anyio` | `>=4` | Async DNS and `fail_after`; already in httpx's stack |
| `idna` | `>=3.7` | UTS #46 host normalisation (FR-15); already in httpx's stack, declared because it is imported |
| dev: `pytest`, `pytest-cov`, `anyio[trio]`, `trustme`, `ruff`, `mypy`, `fastapi`, `build`, `twine` | latest at lock time | tests, TLS test certificates, trio parity, lint, types, examples, packaging checks |

The tooling is `uv`, with the `hatchling` build backend and a `src/` layout. Python is 3.10 or later.
Imports from `httpx._*` and `httpcore._*` are forbidden (NFR-06).

## 9. Directory layout to build

```
pyproject.toml            uv.lock               LICENSE      README.md
SECURITY.md               CHANGELOG.md          AGENTS.md    .gitignore
.github/workflows/ci.yml  (lint, typecheck, test matrix, build; no publishing)
src/pinhttpx/
    __init__.py  py.typed  _errors.py  _ip.py  _hosts.py  _policy.py
    _deadline.py  _resolve.py  _backend.py  _transport.py  _client.py
tests/
    conftest.py           fixtures: backend parametrisation (sync / asyncio / trio), servers
    _servers.py           threaded HTTP and TLS test servers with scripted handlers
    _fakes.py             RecordingBackend, FakeResolver, FlipResolver
    test_errors.py  test_ip.py  test_hosts.py  test_policy.py  test_deadline.py
    test_resolve.py  test_backend.py  test_transport.py  test_client.py  test_tls.py
    test_rebinding.py  test_bypass_matrix.py  test_timeouts_e2e.py  test_parity.py
    test_public_api.py  test_examples.py
examples/
    fastapi_webhook.py    link_preview.py
docs/
    ARCHITECTURE.md  THREAT_MODEL.md  REQUIREMENTS.md
    decisions/0001-rebinding-safe-connection.md
    plans/IMPLEMENTATION_PLAN.md  plans/LESSONS_FROM_PROTOTYPE.md
```
