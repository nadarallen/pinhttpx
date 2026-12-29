# pinhttpx

**SSRF-safe clients and transports for [httpx](https://www.python-httpx.org/), sync and async.**

> **Status: alpha.**
> The implementation and test suite are complete through end-to-end security verification (sync,
> asyncio, and trio). The package is not yet published to PyPI, and APIs remain subject to change
> before 1.0.

![Demo output: eleven SSRF tricks are blocked, each with its reason, and an ordinary public page passes](docs/images/ssrf-demo.png)

*Run it yourself from a clone: `uv run python -m examples.ssrf_demo`. Only the last line needs the internet.*

## The problem

Applications that fetch user-supplied URLs (webhooks, link previews, OAuth/OpenID discovery, URL
importers) risk **Server-Side Request Forgery (SSRF)**:

- `http://169.254.169.254/latest/meta-data/iam/security-credentials/` (cloud metadata)
- `http://127.0.0.1:6379/`, `http://localhost:9200/` (loopback admin ports)
- `http://10.0.0.5/internal-api` (private networks)

The naive check-then-fetch pattern ("resolve hostname, check IP, then call `httpx.get()`") is
vulnerable to **DNS rebinding** (TOCTOU), alternative IP encodings (`2130706433`, `0x7f.1`,
`[::ffff:127.0.0.1]`, `[64:ff9b::a9fe:a9fe]`), IDNA/Unicode host tricks, and redirects from a
public URL to an internal target.

## How pinhttpx works

```mermaid
flowchart TD
    Call["client.get(url)"] --> Hop{"Scheme, port and<br/>host allowed?"}
    Hop -->|no| Stop["SSRFError"]
    Hop -->|yes| DNS["Look up the name once"]
    DNS --> IP{"Every address<br/>public?"}
    IP -->|no| Stop
    IP -->|yes| Dial["Connect to exactly<br/>that address"]
    Dial --> TLS["TLS and Host header<br/>use the original name"]
    TLS --> Body{"Within size and<br/>time limits?"}
    Body -->|no| Stop
    Body -->|"redirect, if followed"| Hop
    Body -->|yes| Done["Response"]
```

pinhttpx plugs into httpx via httpcore's public `NetworkBackend` and `httpx.BaseTransport` /
`httpx.AsyncBaseTransport` APIs:

1. **Per-hop policy checks.** Every request and redirect hop validates scheme, port, normalized host
   lists, and request extensions before dialing.
2. **Resolve once, validate every answer.** DNS resolution happens once inside `connect_tcp`; every
   returned address is classified against an explicit range table plus `is_global` fail-closed. Any
   bad answer rejects the whole answer set.
3. **Pin the socket to the validated IP.** httpcore opens the TCP socket to the validated IP
   literal while keeping the original hostname for the `Host` header, TLS SNI, and certificate
   hostname verification.
4. **Enforce size and wall-clock limits.** Responses enforce `max_response_bytes` on both
   `Content-Length` and streamed bytes, reject compressed responses by default (mitigating
   decompression bombs such as CVE-2026-142228), and bound the whole logical request (DNS, connect,
   TLS, headers, body, and redirects) under a single wall-clock `total_timeout`.

| Part | What it does | Code |
|---|---|---|
| Clients | `SafeClient` and `SafeAsyncClient`, used like httpx's own | `_client.py` |
| Policy | What is allowed: schemes, ports, hosts, networks, limits | `_policy.py`, `_hosts.py` |
| Transport | Checks every request and redirect, size and encoding | `_transport.py` |
| Network backend | Looks up, checks and connects in one step | `_backend.py`, `_resolve.py` |
| Address table | Which addresses are not public, in every spelling | `_ip.py` |
| Deadline | One time limit for the whole request | `_deadline.py` |

All files are in `src/pinhttpx/`. More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Usage

### Sync client

```python
from pinhttpx import SafeClient, SSRFError


def fetch_url(url: str) -> bytes:
    with SafeClient() as client:  # http/https, ports 80/443, public IPs only
        try:
            response = client.get(url)
            response.raise_for_status()
        except SSRFError:
            raise ValueError("URL blocked by SSRF policy") from None
        return response.content
```

### Async client with custom policy

```python
from pinhttpx import Policy, SafeAsyncClient

policy = Policy(
    allowed_ports={80, 443, 8443},
    blocked_hosts=["*.internal.example.com"],
    block_networks=["203.0.113.0/24"],
    max_response_bytes=2 * 1024 * 1024,
    total_timeout=10.0,
)


async def fetch_preview(url: str) -> str:
    async with SafeAsyncClient(policy, follow_redirects=True) as client:
        response = await client.get(url)
        return response.text
```

### Bring your own `httpx.Client` (`safe_client_kwargs`)

If you construct `httpx.Client` or `httpx.AsyncClient` directly around `SafeTransport` /
`SafeAsyncTransport`, always pass `**safe_client_kwargs(policy)` so `trust_env=False`,
`follow_redirects=False`, `max_redirects`, and `Accept-Encoding: identity` match the policy:

```python
import httpx

from pinhttpx import Policy, SafeAsyncTransport, SafeTransport, safe_client_kwargs

policy = Policy(max_redirects=3, total_timeout=10.0)


def sync_fetch(url: str) -> httpx.Response:
    with httpx.Client(
        transport=SafeTransport(policy),
        **safe_client_kwargs(policy),
    ) as client:
        return client.get(url)


async def async_fetch(url: str) -> httpx.Response:
    async with httpx.AsyncClient(
        transport=SafeAsyncTransport(policy),
        **safe_client_kwargs(policy),
    ) as client:
        return await client.get(url)
```

See [`examples/fastapi_webhook.py`](examples/fastapi_webhook.py) and
[`examples/link_preview.py`](examples/link_preview.py) for complete examples.

## Guarantees and the tests behind them

| Guarantee | Proving tests |
|---|---|
| Explicit IPv4/IPv6 block table (including RFC 9780 `100:0:0:1::/64`) and fail-closed `is_global` | `tests/test_ip.py` (`test_blocked_ipv4`, `test_blocked_ipv6`, `test_is_global_fallback_fails_closed`), `tests/test_bypass_matrix.py` (`test_ipv4_literal_forms_blocked`, `test_ipv6_literal_forms_blocked`) |
| Cloud metadata IPs and hostnames always blocked (`allowed_hosts` and `allow_networks` cannot unlock them) | `tests/test_ip.py` (`test_metadata_always_blocked`, `test_metadata_network_cannot_be_unlocked`), `tests/test_policy.py` (`test_metadata_cannot_be_unlocked`), `tests/test_bypass_matrix.py` (`test_hostnames_blocked`) |
| Legacy IPv4 notations parsed consistently; malformed numeric hosts rejected | `tests/test_ip.py` (`test_parse_legacy_ipv4`, `test_parse_rejects_malformed_numeric`), `tests/test_bypass_matrix.py` (`test_ipv4_literal_forms_blocked`) |
| Embedded IPv4 classified inside mapped, compatible, SIIT, NAT64, 6to4, and Teredo addresses | `tests/test_ip.py` (`test_embedded_ipv4_extraction`, `test_embedded_ipv4_is_classified_even_when_prefix_allowed`), `tests/test_bypass_matrix.py` (`test_mapped_forms_blocked`, `test_transition_addresses_blocked_by_default`, `test_transition_addresses_with_prefix_allowed`) |
| Single DNS lookup per new connection; every answer validated; socket dials validated IP | `tests/test_rebinding.py` (`test_resolver_called_once_per_connection`, `test_rebind_on_new_connection_blocked`, `test_no_second_lookup_exists`, `test_dial_target_is_validated_ip`, `test_split_answer_rejected_wholesale`), `tests/test_backend.py` (`test_literal_never_resolves`, `test_name_resolved_once_and_dialled_by_ip`) |
| Original hostname preserved for `Host`, TLS SNI, and certificate verification | `tests/test_tls.py` (`test_host_and_sni_are_hostname`, `test_wrong_hostname_fails_verification`, `test_ip_literal_https_fails_verification`, `test_untrusted_ca_fails`, `test_custom_ssl_context_is_used`) |
| Scheme, port, host, and IP re-validated on every redirect hop; redirect loop capped | `tests/test_transport.py` (`test_scheme_blocked`, `test_port_blocked`, `test_host_blocked_uses_raw_host`), `tests/test_bypass_matrix.py` (`test_scheme_and_port_blocked`, `test_redirect_to_internal_blocked`, `test_two_hop_chain_to_internal_blocked`, `test_redirect_count_capped`) |
| Spelling-independent IDNA/UTS #46 host allow/deny lists; block wins over allow | `tests/test_hosts.py` (`test_normalize_host_idna_equivalence`, `test_normalize_host_uts46_mapping`), `tests/test_policy.py` (`test_blocked_hosts_match_regardless_of_idna_spelling`, `test_blocked_wins_over_allowed`), `tests/test_bypass_matrix.py` (`test_idna_host_list`) |
| Response byte cap on `Content-Length` and streamed body; no-body exemptions (`HEAD`, 204, 304) | `tests/test_transport.py` (`test_content_length_over_cap_rejected`, `test_streamed_over_cap_rejected`, `test_no_body_responses_ignore_content_length`, `test_streaming_iter_raw_hits_cap`), `tests/test_timeouts_e2e.py` (`test_head_with_large_content_length_is_not_too_large`) |
| Compressed responses refused by default (`Accept-Encoding: identity`), mitigating CVE-2026-142228 | `tests/test_transport.py` (`test_compressed_rejected`, `test_identity_encoding_allowed`), `tests/test_bypass_matrix.py` (`test_compressed_redirect_rejected`), `tests/test_client.py` (`test_defaults_applied`, `test_headers_assignment_keeps_accept_encoding_identity`) |
| True wall-clock `total_timeout` across DNS, connect loop, TLS, headers, body, and redirects | `tests/test_timeouts_e2e.py` (`test_total_timeout_bounds_header_phase`, `test_total_timeout_spans_redirect_chain`, `test_total_timeout_bounds_body_drip`, `test_total_timeout_bounds_connect_loop`, `test_total_timeout_bounds_dns`, `test_streaming_body_respects_deadline_after_send_returns`), `tests/test_tls.py` (`test_tls_streams_are_deadline_wrapped`) |
| Client hardening: `trust_env=False`, proxy env vars ignored, unsafe kwargs refused | `tests/test_client.py` (`test_forbidden_kwargs_refused`, `test_http2_true_refused`, `test_trust_env_true_is_refused`, `test_env_proxies_ignored`, `test_safe_client_kwargs_contents`), `tests/test_bypass_matrix.py` (`test_proxy_env_ignored`) |
| Unsafe extensions (`sni_hostname`, `target`) and Unix sockets refused | `tests/test_transport.py` (`test_unsafe_extensions_refused`), `tests/test_backend.py` (`test_unix_socket_refused`) |
| Sync / asyncio / trio parity and public-API-only `httpx`/`httpcore` usage | `tests/test_parity.py` (`test_sync_async_same_outcome`), `tests/test_public_api.py` (`test_no_private_httpx_imports`, `test_declared_dependencies_cover_imports`, `test_public_names_exact`, `test_signatures_match_contract`) |
| Typed frozen `Policy` validation and `SSRFError` hierarchy | `tests/test_policy.py` (`test_frozen`, `test_invalid_values_rejected`), `tests/test_errors.py` (`test_all_errors_subclass_ssrf_error`, `test_total_timeout_is_httpx_timeout`) |
| FastAPI webhook and link-preview examples | `tests/test_examples.py` (`test_fastapi_example_blocks_internal`, `test_fastapi_example_rejects_malformed_host`, `test_fastapi_example_returns_502_on_request_error`, `test_fastapi_example_allows_public`, `test_link_preview_extracts_title`, `test_link_preview_enforces_one_mib_default_cap`, `test_readme_snippets_compile`) |

## Limitations and residual risks

- **Open known issue — async pool contention under deadlines (F1):** Under contended deadlines,
  or when a caller task is cancelled (`task.cancel()`) during a request, a shared
  `SafeAsyncClient`'s httpcore pool slots can stay stuck until the client is recreated. Mitigation
  for now: use per-task clients, or recreate the client after `TotalTimeoutError` or cancellation.
  Tracked by `tests/test_pool_contention.py` (`test_pool_recovers_after_contended_deadlines`); a
  fix is pending a design decision.
- **Opting out of `reject_content_encoding` (CVE-2026-142228):** `httpx` through `0.29.0` has an
  unpatched decompression-bomb vulnerability (CVE-2026-142228). Default `Policy` blocks compressed
  responses before decoding, but setting `reject_content_encoding=False` disables this check and
  has **no decoded-size limit** (`max_response_bytes` counts compressed wire bytes only).
- **Caller-supplied `ssl.SSLContext`:** httpcore mutates a passed `SSLContext` (for example, ALPN
  protocols). Always pass a dedicated `SSLContext` instance rather than sharing one globally.
- **Request `extensions`:** `sni_hostname` and `target` are refused by default. Enabling
  `Policy(allow_unsafe_extensions=True)` lets callers override TLS SNI or the raw request target.
- **Error-message information leakage:** `str(BlockedAddressError)` includes the resolved IP address
  and denial reason. Do not echo exception strings directly to untrusted callers.
- **DNS worker threads:** Both `SafeClient` (via a bounded thread pool) and `SafeAsyncClient`
  (via `anyio.getaddrinfo`) run OS `getaddrinfo` lookups on worker threads so the caller's wait
  obeys `total_timeout`, while the OS resolver call continues on the worker thread until it
  returns. Sustained slow DNS queries can saturate worker threads.
- **Malformed IDNA hostnames:** A malformed IDNA host (e.g. `xn--a`) can raise the `idna`
  library's error (a `ValueError` subclass) from inside `httpx`'s URL handling instead of a
  `pinhttpx` error; callers should treat `ValueError` as an invalid URL.
- **Public IPs you operate and split-horizon DNS:** Public IP space that hosts your own internal
  services is allowed by default unless listed in `blocked_hosts` or `block_networks`.
- **Pooled connection pinning:** Keep-alive connections stay pinned to the IP validated when the
  socket opened; DNS changes take effect on the next new connection.
- **Not a substitute for infrastructure controls:** Pair pinhttpx with network egress firewalling
  and IMDSv2. No external security audit has been performed.

## Non-goals

- No proxy support, HTTP/2, WebSockets, or non-HTTP protocols in 0.1.0.
- No authentication of callers and no response content scanning.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Requirements](docs/REQUIREMENTS.md)
- [ADR 0001: rebinding-safe connections](docs/decisions/0001-rebinding-safe-connection.md)
- [Implementation plan](docs/plans/IMPLEMENTATION_PLAN.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).
