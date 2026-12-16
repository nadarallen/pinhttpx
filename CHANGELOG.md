# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Project tooling, package skeleton, and test harness.
- Exception hierarchy rooted in `SSRFError(httpx.TransportError)` (`_errors.py`).
- IP classification (`ip_block_reason`, `is_public_ip`), metadata network protection, embedded-IPv4 inspection for NAT64 (including RFC 8215 /48, /56, /64, and /96 layouts)/6to4/Teredo/SIIT/IPv4-compatible addresses, strict network parameter validation, and legacy IPv4/IPv6 literal parsing (`_ip.py`).
- Host normalisation with UTS #46 / NFKC pre-mapping before IP-literal detection, wildcard pattern matching, metadata hostnames (`_hosts.py`), and frozen construction-validated `Policy` (`_policy.py`).
