# Threat model — pinhttpx

This is the target threat model for the implementation described in [ARCHITECTURE.md](ARCHITECTURE.md). Each
mitigation names the planned test module that must prove it. Tests are listed in
[plans/IMPLEMENTATION_PLAN.md](plans/IMPLEMENTATION_PLAN.md).

## Asset and attacker

**Asset:** the server's network position. That covers internal services, loopback admin ports, cloud
metadata credentials, and anything reachable only from inside the deployment.

**Attacker:** controls a URL that the application fetches, and everything that URL points to. The attacker
may run an authoritative DNS server with any TTL and any answers, and any HTTP or TLS server on the public
internet, including one that redirects, drips bytes slowly, lies about `Content-Length` or sends compressed
bombs. The attacker cannot run code on the host and cannot change the application's `Policy`.

**Trusted:** the application code, its `Policy`, the local resolver configuration, and the TLS trust store.

## Attacks and mitigations

| # | Attack | Mitigation | Tests |
|---|---|---|---|
| T1 | Direct private, loopback or link-local IP in the URL | Explicit range table plus fail-closed `is_global`, checked on the literal before any socket is opened | `test_ip`, `test_bypass_matrix` |
| T2 | Cloud metadata (`169.254.169.254`, `169.254.0.23`, `169.254.169.123`, `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`, `metadata.google.internal`, ...) | The whole of `169.254.0.0/16` and `fd00:ec2::/32`, plus the listed singletons and hostnames, are always blocked and are checked before `allow_networks` | `test_ip`, `test_hosts`, `test_bypass_matrix` |
| T3 | Alternative IPv4 spellings: decimal, hex, octal, short, mixed, trailing dot | Own legacy-IPv4 parser; malformed numeric hosts rejected; the backend dials the parsed value, so there is no parser differential | `test_ip`, `test_bypass_matrix` |
| T4 | IPv6 spellings: mapped, compatible, SIIT, zone ID, expanded and compressed forms | Mapped addresses unwrapped; compatible and SIIT addresses classified through their embedded IPv4; zone ID stripped | `test_ip`, `test_bypass_matrix` |
| T5 | Transition addresses wrapping internal IPv4 (NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4 `2002::/16`, Teredo `2001::/32`) | Blocked by default. The embedded IPv4 is **also** classified, before `allow_networks`, so allowing the prefix never unlocks loopback, RFC 1918 or metadata | `test_ip`, `test_bypass_matrix` |
| T6 | DNS name that resolves to a private IP | Every answer validated | `test_backend`, `test_rebinding` |
| T7 | DNS rebinding (TTL 0; public on the check, private on the fetch) | One resolution, inside `connect_tcp`; the socket is opened to the validated IP literal | `test_rebinding` |
| T8 | Split answer (one public A record, one private) | The whole answer set is rejected; no cherry-picking | `test_rebinding` |
| T9 | Redirect to an internal target, another scheme or another port | The transport re-checks every hop; the backend re-validates every new connection | `test_transport`, `test_bypass_matrix` |
| T10 | Scheme abuse (`file`, `gopher`, `ftp`, `dict`) and internal port scanning | Scheme allowlist; default ports 80 and 443 only | `test_transport`, `test_bypass_matrix` |
| T11 | Host deny-list or allow-list bypass through IDNA spelling (`bücher.example` vs `xn--bcher-kva.example`), upper case or a trailing dot | Patterns and request hosts are both compared as lowercase A-labels; the request host comes from `url.raw_host` | `test_hosts`, `test_bypass_matrix` |
| T12 | Huge or endless body | `max_response_bytes` enforced on `Content-Length` and on the streamed byte count | `test_transport` |
| T13 | Slow drip during the headers or body, a long redirect chain, many black-holed A records, slow DNS | One wall-clock deadline per logical request, enforced on DNS, each connect attempt, each socket read and write, each body chunk and each hop | `test_deadline`, `test_timeouts_e2e` |
| T14 | Decompression bomb | Compressed responses refused by default; `Accept-Encoding: identity` sent | `test_transport`, `test_client` |
| T15 | Proxy bypass through environment variables or explicit options | `trust_env` forced off; `proxy`, `proxies`, `mounts`, `transport` and `app` refused | `test_client` |
| T16 | Host, SNI or certificate confusion caused by connecting to an IP | The httpcore origin keeps the hostname; verified against a local TLS server with positive and negative certificates | `test_tls` |
| T17 | Caller-forwarded `extensions` (`sni_hostname`, `target`) changing SNI or the request line | Refused unless `Policy(allow_unsafe_extensions=True)` | `test_transport` |
| T18 | Unix-domain sockets | `connect_unix_socket` always refuses | `test_backend` |

## Out of scope and residual risk

- **Information leak through errors.** A blocked-address error tells the caller that the target is internal,
  and `str(exc)` contains the resolved IP. Applications should not echo it to untrusted users.
- **Sync DNS worker threads.** The caller's wait on `getaddrinfo` is bounded, but the worker thread runs
  until the OS resolver returns. Sustained slow DNS can therefore keep pool threads busy.
- **Public IPs you operate.** Services on public IPs are not "internal" to this library. List them in
  `blocked_hosts` or `block_networks`.
- **Split-horizon or operator NAT64.** If your network has public-looking addresses that are internal, add
  them to `block_networks`. `allow_networks` is for deliberate exceptions only.
- **Pooled connections** stay pinned to the IP validated when they were opened. That is safe, but a DNS
  change is only seen on the next new connection.
- **`reject_content_encoding=False`.** The decoded body size is then unbounded by `max_response_bytes`.
- **A caller-supplied `ssl.SSLContext`** is mutated by httpcore (for example its ALPN protocols). Pass a
  dedicated context.
- **Public open redirectors** are fine, because the final hop is still validated. Services that forward
  requests on the server side (fetch-as-a-service) are not something this library can see.
- **Not a substitute** for network egress controls and IMDSv2. Use those too (defence in depth, as OWASP
  recommends).
- No external security audit has been performed.
