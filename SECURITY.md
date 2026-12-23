# Security Policy

## Supported versions

`pinhttpx` is currently pre-release (`0.1.0.dev0` on `main`). Security fixes target `main` and the
upcoming `0.1.0` release.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately through
[GitHub Security Advisories](https://github.com/nadarallen/pinhttpx/security/advisories/new).
Include a minimal reproduction, affected Python / `httpx` / `httpcore` versions, and the `Policy`
configuration used.

## Scope

In scope for `pinhttpx` security issues:

- Bypassing scheme, port, host, CIDR, metadata, or embedded-IPv4 validation in `src/pinhttpx/`.
- DNS rebinding or parser differentials between IP validation and socket dialing.
- Redirect hop validation bypasses.
- Response-size budget (`max_response_bytes`), `Content-Encoding`, or wall-clock `total_timeout`
  bypasses under default policy settings.
- Client hardening bypasses (`trust_env`, proxy environment variables, unsafe request extensions).

Out of scope:

- Vulnerabilities in applications that echo `BlockedAddressError` details to untrusted callers.
- Attacks on targets explicitly permitted via `allow_networks`, `allowed_hosts`, or
  `allow_unsafe_extensions=True`.
- Host-level compromise or missing network egress controls / IMDSv2.

## Known upstream and opt-out advisories

- **CVE-2026-142228 (`httpx` decompression bomb through `0.29.0`):** `pinhttpx`'s default
  `Policy(reject_content_encoding=True)` mitigates this vulnerability by refusing any non-identity
  `Content-Encoding` before `httpx` decodes the body (including on redirect hops). Opting out with
  `Policy(reject_content_encoding=False)` disables this protection and has **no decoded-size
  limit** because `max_response_bytes` bounds compressed wire bytes only.

## Audit status

No external security audit has been performed on `pinhttpx`.
