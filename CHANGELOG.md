# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-24

First release (alpha).

### Added

- `SafeAsyncTransport` gates requests with a semaphore sized to `max_connections`, so contended deadlines no longer leave async pool slots stuck (F1).
- Minimum Python is 3.11; CI covers 3.11 to 3.15.
- Project tooling, package skeleton, and deterministic HTTP/TLS/fake-resolver test harness (`pyproject.toml`, `tests/`).
- Exception hierarchy rooted in `SSRFError(httpx.TransportError)` including `BlockedSchemeError`, `BlockedPortError`, `BlockedHostError`, `BlockedAddressError`, `BlockedRequestError`, `ResponseTooLargeError`, `UnsupportedContentEncodingError`, and `TotalTimeoutError` (`_errors.py`).
- IP classification (`ip_block_reason`, `is_public_ip`), un-unlockable cloud metadata network protection, RFC 9780 dummy prefix `100:0:0:1::/64`, embedded-IPv4 inspection for NAT64 (RFC 8215 /48, /56, /64, and /96), 6to4, Teredo, SIIT, and IPv4-compatible addresses, and legacy IPv4/IPv6 literal parsing (`_ip.py`).
- Host normalisation with UTS #46 / NFKC pre-mapping, IP-literal canonicalisation, metadata hostname list (`_hosts.py`), and frozen construction-validated `Policy` (`_policy.py`).
- Wall-clock `Deadline` and `ContextVar` / extension propagation (`_deadline.py`), and bounded sync/async DNS resolution with `Resolver` and `AsyncResolver` (`_resolve.py`).
- Rebinding-safe `SafeNetworkBackend` and `SafeAsyncNetworkBackend`, `validate_addresses`, and `DeadlineStream` / `AsyncDeadlineStream` (`_backend.py`).
- Sync and async SSRF-safe transports (`SafeTransport`, `SafeAsyncTransport`) with per-hop request checks, response header/body size caps, `Content-Encoding` enforcement (mitigating CVE-2026-142228), exception mapping, and wall-clock deadline enforcement (`_transport.py`).
- Sync and async SSRF-safe clients (`SafeClient`, `SafeAsyncClient`) and `safe_client_kwargs` helper with per-send deadline scoping, `Accept-Encoding: identity` preservation across `headers` assignment, and refusal of unsafe or ignored client kwargs (`_client.py`).
- End-to-end security test suites covering the SSRF bypass matrix (`test_bypass_matrix.py`), DNS rebinding (`test_rebinding.py`), TLS SNI/verification/deadlines (`test_tls.py`), wall-clock timeouts (`test_timeouts_e2e.py`), sync/async parity and public-API contract (`test_parity.py`, `test_public_api.py`), and an F1 pool contention regression test (`test_pool_contention.py`).
- Runnable FastAPI webhook and link-preview examples (`examples/fastapi_webhook.py`, `examples/link_preview.py`, `tests/test_examples.py`).
- Alpha `README.md` with test-backed guarantees table and documented limitations (F1, CVE-2026-142228 opt-out, residual risks), `SECURITY.md`, and `Policy.reject_content_encoding` docstring.
