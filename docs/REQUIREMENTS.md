# Requirements — pinhttpx

IDs are stable. Never renumber or drop one. A requirement that is withdrawn stays in the table, marked
`withdrawn`, with a change-log entry. The "Tests" column names the test modules from
[`plans/IMPLEMENTATION_PLAN.md`](plans/IMPLEMENTATION_PLAN.md) that must verify each requirement.

## Functional

| ID | Requirement | Priority | Tests |
|---|---|---|---|
| FR-01 | Block private, loopback, link-local, multicast, reserved, unspecified, CGNAT, benchmarking and documentation ranges (IPv4 and IPv6) using an explicit table, with `ipaddress.is_global` as a second fail-closed filter | must | `test_ip.py` |
| FR-02 | Classify IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`) and SIIT addresses by their embedded IPv4. Block NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`) and Teredo (`2001::/32`) by default | must | `test_ip.py` |
| FR-03 | Always block cloud-metadata endpoints: the whole of `169.254.0.0/16`, `fd00:ec2::/32`, `168.63.129.16`, `100.100.100.200`, `192.0.0.192`, `fd20:ce::254`, and the metadata hostnames. `allow_networks` can never re-enable them | must | `test_ip.py`, `test_hosts.py`, `test_bypass_matrix.py` |
| FR-04 | Treat decimal, octal, hex, short (`127.1`) and trailing-dot IPv4 notations as the IP they denote. Reject malformed numeric hosts (overflow, five parts) | must | `test_ip.py`, `test_bypass_matrix.py` |
| FR-05 | Resolve once per new connection, validate every answer (one bad answer rejects all), connect to the validated IP. Host header, SNI and certificate verification keep the original hostname | must | `test_backend.py`, `test_tls.py`, `test_rebinding.py` |
| FR-06 | Re-validate scheme, port, host and IPs on every redirect hop | must | `test_transport.py`, `test_bypass_matrix.py` |
| FR-07 | Allowed schemes (default `http`, `https`) and ports (default 80, 443) | must | `test_transport.py` |
| FR-08 | Optional host allowlist and denylist (exact names and `*.suffix`) and CIDR allow and deny lists. Deny wins | should | `test_policy.py`, `test_hosts.py` |
| FR-09 | Maximum response size, enforced on `Content-Length` and on streamed bytes | must | `test_transport.py` |
| FR-10 | Reject compressed responses by default, so the size cap bounds the decoded size. Clients send `Accept-Encoding: identity` | should | `test_transport.py`, `test_client.py` |
| FR-11 | Sync and async clients (asyncio, and trio through anyio) with identical behaviour | must | every integration test runs sync, asyncio and trio |
| FR-12 | Exception hierarchy rooted in `SSRFError(httpx.TransportError)` | must | `test_errors.py` |
| FR-13 | Typed, frozen `Policy`, validated at construction | must | `test_policy.py` |
| FR-14 | Refuse client options that bypass the checks: `transport`, `mounts`, `proxy`, `proxies`, `app`, `http2=True`, `trust_env=True` | must | `test_client.py` |
| FR-15 | Host allow and deny matching is spelling-independent: patterns and request hosts are both compared as lowercase IDNA A-labels (UTS #46), without a trailing dot | must | `test_hosts.py`, `test_bypass_matrix.py` |
| FR-16 | For NAT64, 6to4, Teredo, IPv4-compatible and SIIT addresses, the embedded IPv4 is classified **as well as** the outer address, even when the outer prefix is in `allow_networks`. Either being blocked blocks the request | must | `test_ip.py`, `test_bypass_matrix.py` |
| FR-17 | `total_timeout` is a true wall-clock deadline for one logical request: DNS, every connect attempt, request write, the header phase, the body, and every redirect hop all share one deadline | must | `test_deadline.py`, `test_transport.py`, `test_timeouts_e2e.py` |
| FR-18 | Responses that cannot have a body (`HEAD` requests, status 1xx, 204, 304) are not rejected because of their `Content-Length` | must | `test_transport.py` |
| FR-19 | Refuse caller-supplied request extensions that change where or how the request is sent (`sni_hostname`, `target`) unless the policy opts in | should | `test_transport.py` |
| FR-20 | Provide `safe_client_kwargs(policy)` so people who build their own `httpx.Client` around `SafeTransport` get the right headers, redirect limit and `trust_env=False` | should | `test_client.py` |
| FR-21 | Unix-domain socket connections are always refused | must | `test_backend.py` |

## Non-functional

| ID | Requirement | Target |
|---|---|---|
| NFR-01 | Typing | `py.typed` shipped; `mypy --strict` clean on `src` and `tests` |
| NFR-02 | Lint and format | `ruff check .` and `ruff format --check .` clean, Markdown included |
| NFR-03 | Coverage | ≥ 90 % line and branch, enforced in CI |
| NFR-04 | Python versions | 3.11, 3.12, 3.13, 3.14, 3.15 in the CI matrix |
| NFR-05 | Runtime dependencies | `httpx`, `httpcore`, `anyio`, `idna` only, each declared explicitly with bounds |
| NFR-06 | Public APIs only | no imports from `httpx._*` or `httpcore._*`; enforced by a test |
| NFR-07 | No secrets and no personal or absolute local paths in the repository | checked in review |
| NFR-08 | CI builds an sdist and a wheel and checks them. No package-index publishing workflow exists until the owner approves one | CI `build` job |

## Open questions

- Should a later version support proxies, with the proxy itself pinned and validated? Refused for now.
- Should HTTP/2 be supported? Refused for now (FR-14).

## Change log

- 2026-12-15: FR-01..14 and NFR-01..06 defined for the prototype.
- 2026-12-15: After the prototype QA review: FR-02, FR-03 and FR-14 tightened; FR-15..21 and NFR-07..08 added.
  The test-file names now refer to the planned layout in `plans/IMPLEMENTATION_PLAN.md`.
