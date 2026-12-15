# 0001 — Rebinding-safe connections through a custom httpcore network backend

- **Status:** Accepted
- **Date:** 2026-12-15
- **Requirements:** FR-05, FR-06, FR-14, FR-16, FR-17, NFR-06
- **Evidence:** httpcore 1.0.9 and httpx 0.28–0.29 source; a working prototype, validated by an independent
  QA review (findings in [../plans/LESSONS_FROM_PROTOTYPE.md](../plans/LESSONS_FROM_PROTOTYPE.md))

## Context

If an application validates a URL's DNS answer and then lets the HTTP client resolve the name again, it has
a time-of-check/time-of-use hole. In DNS rebinding the attacker's DNS server answers with TTL 0, giving a
public IP the first time and `127.0.0.1` the second. The fix is a single resolution whose result is the
thing that gets connected to. The Host header, SNI and certificate verification must still use the original
hostname.

## httpcore extension points (verified in the source)

1. `httpcore.ConnectionPool(network_backend=...)` and `AsyncConnectionPool(...)` pass the backend to every
   connection they create.
2. `HTTPConnection._connect` calls `network_backend.connect_tcp(host=origin.host, port, timeout,
   local_address, socket_options)`, where `host` is the hostname from the URL. Afterwards, for https, it calls
   `stream.start_tls(ssl_context, server_hostname=sni_hostname or origin.host)`. A backend that connects to
   an IP inside `connect_tcp` therefore leaves the Host header, SNI and hostname verification untouched.
3. `NetworkBackend`, `AsyncNetworkBackend`, `NetworkStream`, `SyncBackend`, `AnyIOBackend` and
   `SOCKET_OPTION` are public httpcore exports.
4. `httpx.HTTPTransport` does not accept a `network_backend`. Reaching its pool would mean overwriting a
   private attribute.
5. httpcore retries only `ConnectError` and `ConnectTimeout`, and only when `retries > 0`. Other
   exceptions, including ours, propagate unchanged after the pool cleans up.
6. httpx sends every redirect hop through `transport.handle_request`, so a transport is a per-hop choke point.

## Options considered

| Option | Security | Cost | Complexity | Scalability | Maintainability | Notes |
|---|---|---|---|---|---|---|
| A. Pre-resolve in the client, rewrite the URL host to the IP, set Host and SNI by hand | ok | high | high | ok | poor | Must patch `sni_hostname` and the certificate hostname per request; breaks pool keys; easy to get TLS wrong |
| B. Custom httpcore network backend that resolves, validates and connects in one call | strong | low | low | good (pool unchanged) | good (public API) | **Chosen** |
| C. Subclass `HTTPTransport` and overwrite its private `_pool` | strong | low | low | good | fragile (private attribute) | Rejected under NFR-06 |
| D. Validate, then fetch (resolve twice) | **broken** (rebinding) | lowest | lowest | good | good | Rejected: it is the vulnerability |
| E. Patch `socket.getaddrinfo` globally | weak | low | medium | poor | poor | Global side effects and thread races |

## Decision

**Option B.**

- `SafeNetworkBackend` and `SafeAsyncNetworkBackend` resolve inside `connect_tcp`. IP literals, including
  legacy decimal, octal and hex forms, are parsed and never touch DNS. Every answer is classified, and one
  bad record rejects the whole answer. The backend then dials the validated IP literal through the stock
  inner backend.
- `SafeTransport` and `SafeAsyncTransport` wrap a public `httpcore.ConnectionPool` built with that backend.
  They run the per-request checks on scheme, port, host and extensions (so every redirect hop is checked),
  and they enforce size limits on the response stream.
- `SafeClient` and `SafeAsyncClient` subclass the httpx clients, install the transport, force
  `trust_env=False`, and refuse `transport`, `proxy`, `proxies`, `mounts`, `app`, `http2=True` and
  `trust_env=True`.

Two refinements, adopted after the prototype review, are part of this decision:

1. **Embedded IPv4 is classified before `allow_networks`.** For translation addresses (NAT64, 6to4, Teredo,
   IPv4-compatible, SIIT), the embedded IPv4 is classified in its own right. The metadata networks cover the
   whole of `169.254.0.0/16` and `fd00:ec2::/32`, not single addresses.
2. **One wall-clock deadline per logical request.** It travels in a `ContextVar`, set by the client's
   `send`, with a fallback to a request extension for plain `httpx.Client` users. It is enforced by clamping
   every httpcore timeout, and by a `DeadlineStream` wrapper that the backend puts around every network
   stream it returns. That wrapper uses only the public `NetworkStream` interface, so DNS, every connect
   attempt, every socket read and write, and every redirect hop share one budget.

## Consequences

- Positive: no second lookup exists. TLS, SNI and Host are correct by construction, which is tested against
  a local TLS server. Only public httpcore APIs are used.
- Pooled connections stay open to the IP validated when they were created. That is safe, because it is the
  same validated peer, but a DNS change is only noticed on the next new connection.
- httpcore exceptions must be translated by our own table, because `HTTPTransport` is bypassed.
- No proxies and no HTTP/2 in the first release.
- The sync DNS lookup runs on a worker thread so the caller's wait can be bounded. The worker itself cannot
  be interrupted.
- Compatibility risk: the design depends on httpcore calling `connect_tcp` with the origin hostname, and
  passing that hostname to `start_tls`. This holds for 1.0.x. `httpcore<2` is declared, and
  `test_tls.py` and `test_backend.py` fail if the behaviour changes.

## Rejected alternatives

See the table. Also rejected: per-hop deadlines, because a redirect chain multiplied the budget in the
prototype, and deadline checks only between body chunks, because a header drip outlived the budget.
