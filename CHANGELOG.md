# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Project tooling, package skeleton, and test harness.
- Exception hierarchy rooted in `SSRFError(httpx.TransportError)` (`_errors.py`).
- IP classification (`ip_block_reason`, `is_public_ip`), metadata network protection, embedded-IPv4 inspection for NAT64 (including RFC 8215 /48, /56, /64, and /96 layouts)/6to4/Teredo/SIIT/IPv4-compatible addresses, strict network parameter validation, and legacy IPv4/IPv6 literal parsing (`_ip.py`).
- Host normalisation with UTS #46 / NFKC pre-mapping, IP-literal canonicalisation (unwrapping IPv4-mapped addresses and stripping IPv6 brackets/zone IDs), rejection of `%` outside IPv6 zone IDs and IP-like wildcard suffixes, metadata hostnames (`_hosts.py`), and frozen construction-validated `Policy` with scheme syntax and `total_timeout` overflow checks (`_policy.py`).
- Wall-clock `Deadline` and `ContextVar` / extension resolution (`_deadline.py`), and sync/async bounded DNS resolution with `Resolver` and `AsyncResolver` exports (`_resolve.py`).
- Rebinding-safe `SafeNetworkBackend` and `SafeAsyncNetworkBackend`, `validate_addresses`, and `DeadlineStream` / `AsyncDeadlineStream` (`_backend.py`).
- Sync and async SSRF-safe transports (`SafeTransport`, `SafeAsyncTransport`) with per-hop request checks, response header/body size caps, `Content-Encoding` enforcement, exception mapping, and wall-clock deadline enforcement (`_transport.py`).
- Sync and async SSRF-safe clients (`SafeClient`, `SafeAsyncClient`) and `safe_client_kwargs` helper with per-send deadline scoping, `Accept-Encoding: identity` preservation across `headers` assignment, safe defaults, and refusal of unsafe or ignored client kwargs (`transport`, `mounts`, `proxy`, `proxies`, `app`, `cert`, `http1=False`, `http2=True`, `trust_env=True`) (`_client.py`).
- End-to-end MS8 security suites: full SSRF bypass matrix (`test_bypass_matrix.py`), DNS rebinding tests (`test_rebinding.py`), TLS SNI/verification/deadline tests (`test_tls.py`), wall-clock timeout tests (`test_timeouts_e2e.py`), sync/async parity and public API contract tests (`test_parity.py`, `test_public_api.py`), RFC 9780 dummy prefix `100:0:0:1::/64` in `_ip.py`, meaningful `HTTPS_PROXY` test via `tls_server`, and `slow` marker / 90% coverage enforcement in `pyproject.toml`.
