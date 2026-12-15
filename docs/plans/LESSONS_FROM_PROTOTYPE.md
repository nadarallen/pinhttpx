# Lessons from the prototype

Before this plan, a working prototype was built and then reviewed by an independent, adversarial QA pass.
Under the default policy the review found no SSRF bypass. It did find 3 major and 7 minor problems. This
file turns every finding into **must avoid** and **must test** items for the clean implementation. The
test names refer to [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).

> **Prototype branch.** The prototype source, its 220 tests, the full QA review
> (`docs/progress/reviews/qa-pre-publish.md`) and 8 proposed failing regression tests
> (`tests/test_qa_proposed.py`) are kept on a **local-only** git branch named `prototype`. It has never been
> pushed and must not be pushed. If you work in the original checkout, consult it with
> `git show prototype:<path>` or `git diff main prototype -- <path>`. Do not merge it, and do not copy code
> from it without re-reading that code against this file. The plan is the source of truth.

## What held up (keep doing this)

- Resolving inside `connect_tcp` and dialing the validated literal: rebinding and split answers were both
  blocked, and the resolver was called exactly once per new connection.
- An own legacy-IPv4 parser whose output is what gets dialed. With no second parser, there is no parser
  differential.
- Checking in the transport, so every redirect hop is checked.
- TLS: hostname pinned to an IP still produced the correct Host and SNI and a verified certificate. The
  wrong name and an IP-literal https URL failed verification, as they should.
- Aborting a response (size, timeout, cancellation) left the pool reusable.
- Proxy environment variables were ignored.

## Major findings

### M1 — Host lists bypassed through IDNA spelling

`httpx.URL.host` decodes punycode **only when the first label starts with `xn--`**. So `www.bücher.example`
becomes `www.xn--bcher-kva.example` while `bücher.example` stays Unicode. The patterns were compared as
written, so no single spelling of a pattern matched every request form.

- **Must avoid:** comparing `url.host` with patterns. Storing patterns un-normalised. Handling Unicode in
  only one of the two sides.
- **Must do:** take the host from `url.raw_host.decode("ascii")`. Normalise both patterns and hosts to
  lowercase UTS #46 A-labels without a trailing dot. Keep the leading `*.`. Normalise `METADATA_HOSTNAMES`
  the same way.
- **Must test:**
  - `test_hosts.py::test_normalize_host_idna_equivalence[...]`
  - `test_hosts.py::test_pattern_matches_all_spellings[...]`
  - `test_policy.py::test_blocked_hosts_match_regardless_of_idna_spelling[...]` (both directions)
  - `test_policy.py::test_allowed_hosts_unicode_pattern_allows_punycode_request`, the fail-closed DX bug
  - `test_bypass_matrix.py::test_idna_host_list[...]`, end to end through the client

### M2 — Embedded IPv4 escaped once a translation prefix was allowed; metadata list incomplete

In IPv6-only and DNS64 deployments every IPv4 site resolves to `64:ff9b::a.b.c.d`, so users naturally add
`allow_networks=["64:ff9b::/96"]`. That unlocked `64:ff9b::a9fe:a9fe` (metadata), `64:ff9b::7f00:1` and
`64:ff9b::a00:1`. The same happened with `2002::/16`. Separately, `allow_networks=["169.254.0.0/16"]`
unlocked metadata IPs that were missing from a hand-written list (`169.254.0.23`, `169.254.169.123`). The
README claimed metadata could not be unlocked.

- **Must avoid:** checking `allow_networks` before the embedded address. Classifying only the outer IPv6
  address. Using a list of single metadata IPs inside the link-local range.
- **Must do:** implement `embedded_ipv4()` for NAT64 /96, local-use NAT64 /48 (both readings), 6to4,
  Teredo (server and de-obfuscated client), IPv4-compatible and SIIT. Classify every embedded address
  through metadata, `block_networks` and the table **before** `allow_networks` applies to the outer address.
  Make all of `169.254.0.0/16` and `fd00:ec2::/32` non-unlockable.
- **Must test:**
  - `test_ip.py::test_embedded_ipv4_extraction[...]`
  - `test_ip.py::test_embedded_ipv4_is_classified_even_when_prefix_allowed[...]`, covering
    `64:ff9b::a9fe:a9fe`, `64:ff9b::7f00:1` and `2002:a9fe:a9fe::` with `64:ff9b::/96` and `2002::/16`
    allowed
  - `test_ip.py::test_metadata_network_cannot_be_unlocked[...]`, covering `169.254.0.23` and
    `169.254.169.123` with `169.254.0.0/16` allowed
  - `test_ip.py::test_allowed_nat64_prefix_still_allows_public_embedded`, the positive control
  - `test_bypass_matrix.py::test_transition_addresses_with_prefix_allowed[...]`

### M3 — `total_timeout` was not a wall-clock cap

The deadline was recomputed **per hop** and checked **only when a body chunk arrived**. DNS and the
sequential connect loop ran outside it.

- A header drip (one line every 0.5 s) with `total_timeout=1.0` ran for about 4 s. With a drip just under
  the read timeout, it is unbounded up to h11's header limit, which means days.
- 5 redirect hops at 0.8 s each, with `total_timeout=1.0`, returned 200 OK after about 4 s.
- 6 black-holed A records, with `connect=0.5` and `total_timeout=1.0`, timed out only after about 3 s.

- **Must avoid:** computing the deadline per hop. Checking it only between body chunks. Leaving DNS or the
  connect loop outside it. Claiming "wall-clock" in the docs before the tests prove it.
- **Must do:** follow ARCHITECTURE section 5. Use one `Deadline` per `send()`, carried in a `ContextVar`,
  with an extension fallback. Clamp every timeout. Put `DeadlineStream` around every network stream,
  including the one `start_tls` returns. Check the deadline before each connect attempt. Bound DNS. In
  async, use `anyio.fail_after`. Map timeouts that happen after the deadline to `TotalTimeoutError`.
- **Must test:**
  - `test_timeouts_e2e.py::test_total_timeout_bounds_header_phase[sync|asyncio|trio]`
  - `test_timeouts_e2e.py::test_total_timeout_spans_redirect_chain[...]`
  - `test_timeouts_e2e.py::test_total_timeout_bounds_connect_loop[...]`
  - `test_timeouts_e2e.py::test_total_timeout_bounds_dns[...]`
  - `test_timeouts_e2e.py::test_total_timeout_bounds_body_drip[...]`
  - `test_deadline.py::*`, the unit level

## Minor findings

| # | Finding | Must avoid | Must test |
|---|---|---|---|
| m1 | A `HEAD` request (or a 204 or 304 response) with a large `Content-Length` raised `ResponseTooLargeError` | Applying the Content-Length cap to responses that cannot have a body | `test_transport.py::test_no_body_responses_ignore_content_length[HEAD\|204\|304]` |
| m2 | The README's "bring your own client" recipe kept httpx's default `Accept-Encoding` (so every compressing server failed) and httpx's 20 redirects | Documenting a bare `httpx.Client(transport=SafeTransport())` without the right kwargs | `test_client.py::test_safe_client_kwargs_contents`, `test_client.py::test_plain_client_with_safe_kwargs_works_against_gzip_capable_server`, `test_examples.py::test_readme_snippets_compile` |
| m3 | `ruff format --check .` reformatted a README code block, so CI lint was red | Unformatted Python inside Markdown | CI lint job; `uv run ruff format --check .` in every acceptance command |
| m4 | `httpcore` was imported but not declared (and later `idna` too) | Relying on transitive dependencies | `test_public_api.py::test_declared_dependencies_cover_imports` |
| m5 | Any `trust_env` keyword, including `False`, raised `TypeError`, against the docs | Refusing safe values | `test_client.py::test_trust_env_false_is_accepted`, `test_client.py::test_trust_env_true_is_refused` |
| m6 | A caller's `ssl.SSLContext` is mutated by httpcore (ALPN) | Silently sharing contexts | Docs: a README limitation, plus `test_tls.py::test_custom_ssl_context_is_used` |
| m7 | Caller-controlled `extensions` (`sni_hostname`, `target`) change SNI or the request line | Forwarding untrusted extensions | `test_transport.py::test_unsafe_extensions_refused[...]`, `test_transport.py::test_unsafe_extensions_allowed_when_opted_in` |
| m7b | `reject_content_encoding=False` makes the decoded size unbounded (5 MB decoded under a 100 kB cap) | Not saying so | Docs: README and threat model |

## Process lessons

- **Docs must not claim what tests do not prove.** Three README claims were false or partly false: metadata
  could not be unlocked, the timeout was wall-clock, and the recipe was safe. Every claim in the README
  needs a test named next to it in this plan.
- **Python 3.11, 3.13, 3.14 and trio were unverified** in the prototype. CI must run the full matrix, and
  every integration test must run on sync, asyncio and trio.
- **Keep the regression tests.** The 8 proposed failing tests from the review are reproduced, by name, in
  the plan, in milestones MS2, MS3, MS6 and MS8 (see the mapping table near the top of the plan). They must exist and pass before release.
