# pinhttpx

**SSRF-safe clients and transports for [httpx](https://www.python-httpx.org/), sync and async.**

> **Status: architecture/planning — implementation in progress.**
> Nothing in this repository is usable yet. Every feature and code example below is **planned**, not
> shipped. The package is not on PyPI. See [`docs/plans/IMPLEMENTATION_PLAN.md`](docs/plans/IMPLEMENTATION_PLAN.md)
> for progress.

## The problem

Many applications fetch URLs that a user supplied: webhook deliveries, link previews, "import from URL",
avatar and image fetchers, OAuth/OpenID discovery documents. If the server fetches whatever it is given, an
attacker can point it at things only the server can reach:

- `http://169.254.169.254/latest/meta-data/iam/security-credentials/` (cloud credentials)
- `http://127.0.0.1:6379/`, `http://localhost:9200/` (admin ports, databases)
- `http://10.0.0.5/internal-api` (private services)

This is **Server-Side Request Forgery (SSRF)**. The usual fix, "resolve the hostname, check the IP, then
fetch", is broken. The HTTP client resolves the name a second time, and an attacker-controlled DNS server can
answer with a public IP for the check and `127.0.0.1` for the fetch. That is **DNS rebinding**, a
time-of-check/time-of-use bug. There are also many alternative spellings of internal addresses
(`2130706433`, `0x7f.1`, `[::ffff:127.0.0.1]`, `[64:ff9b::a9fe:a9fe]`, Unicode hostnames) and redirects that
bounce a "safe" URL to an internal one.

## The approach (planned)

pinhttpx plugs into httpx at the connection layer, through httpcore's public network-backend interface:

1. **Resolve once.** DNS is resolved exactly once per new connection, inside the connect step.
2. **Validate every answer.** Every resolved IP is classified against a fixed table of non-public ranges
   (loopback, RFC 1918, link-local, CGNAT, multicast, reserved, documentation, NAT64, 6to4, Teredo, ...)
   and cloud-metadata endpoints. If any answer is bad, the whole answer set is rejected.
3. **Pin the connection.** The socket is opened to the IP that was validated, so no second lookup exists to
   rebind. The Host header, TLS SNI and certificate verification still use the original hostname.
4. **Re-validate every redirect hop.** Scheme, port, host and IPs are checked again for each hop.
5. **Enforce limits.** A response-size cap that covers both `Content-Length` and streamed bytes, a real
   wall-clock deadline that covers DNS, connect, headers, body and the whole redirect chain, and refusal of
   compressed bodies by default (decompression bombs).

## Who it is for

Python and FastAPI developers who fetch user-supplied URLs and want a drop-in `httpx.Client` /
`httpx.AsyncClient` that is safe by default.

## Planned features

- `SafeClient` and `SafeAsyncClient` as drop-in subclasses of `httpx.Client` and `httpx.AsyncClient`, with
  identical behaviour on asyncio and trio.
- `SafeTransport` and `SafeAsyncTransport` for people who build their own client.
- A typed, frozen `Policy` covering schemes, ports, host allow and deny lists (IDNA-normalised), CIDR allow
  and deny lists, size cap, wall-clock deadline, redirect cap and compression handling.
- Embedded IPv4 is classified inside IPv4-mapped, NAT64, 6to4 and Teredo addresses, even when the prefix
  has been allowed.
- Cloud-metadata ranges can never be unlocked by `allow_networks`.
- An exception hierarchy rooted in `SSRFError`, which is an `httpx.TransportError`.
- Typed (`py.typed`), `mypy --strict` clean, Python 3.10 to 3.14, and no runtime dependencies beyond httpx and
  its own stack.

## Planned API (not implemented yet)

```python
# PLANNED API: does not work yet
from pinhttpx import Policy, SafeClient, SSRFError

with SafeClient() as client:  # safe defaults: http/https, ports 80/443, public IPs only
    try:
        r = client.get(user_supplied_url)
    except SSRFError as exc:
        ...  # blocked by policy: do not echo str(exc) to untrusted users
```

```python
# PLANNED API: does not work yet
from pinhttpx import Policy, SafeAsyncClient

policy = Policy(
    allowed_ports={80, 443, 8443},
    blocked_hosts=["*.internal.example.com"],
    block_networks=["203.0.113.0/24"],
    max_response_bytes=2 * 1024 * 1024,
    total_timeout=10.0,
)

async with SafeAsyncClient(policy, follow_redirects=True) as client:
    r = await client.get("https://example.com/preview")
```

```python
# PLANNED API: does not work yet (FastAPI webhook delivery)
from fastapi import FastAPI, HTTPException
from pinhttpx import SafeAsyncClient, SSRFError

app = FastAPI()

@app.post("/webhooks/test")
async def test_webhook(url: str) -> dict[str, int]:
    async with SafeAsyncClient() as client:
        try:
            r = await client.post(url, json={"ping": True})
        except SSRFError:
            raise HTTPException(400, "URL not allowed") from None
    return {"status": r.status_code}
```

## Non-goals

- Not a replacement for network egress controls or IMDSv2. Use those too (defence in depth).
- No proxy support, HTTP/2, WebSockets or non-HTTP protocols in the first release.
- No authentication of callers and no content scanning.

## Prior art

`ssrfguard` implements the same core idea (resolve once, validate, connect to the validated address). This
project aims to differ through sync and async parity in one package, built-in size and wall-clock limits,
an interpreter-independent range table, per-hop policy, a written threat model, and use of public httpcore
APIs only. Compare before choosing.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Requirements](docs/REQUIREMENTS.md)
- [ADR 0001: rebinding-safe connections](docs/decisions/0001-rebinding-safe-connection.md)
- [Implementation plan](docs/plans/IMPLEMENTATION_PLAN.md)
- [Lessons from the prototype](docs/plans/LESSONS_FROM_PROTOTYPE.md)

## License

MIT. See [LICENSE](LICENSE).
