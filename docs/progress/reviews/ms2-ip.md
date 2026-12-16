# Review: MS2 IP classification (T2.1 to T2.3)

- Branch: `t3/ms2-ip-classification` (120965d, 6df2bd1, 12f6841 on `main` 97b17b5)
- Scope: `src/pinhttpx/_ip.py`, `tests/test_ip.py`, `__init__.py` exports, CHANGELOG, plan checkboxes
- Reviewer: independent qa-reviewer (adversarial). No source edits were made.

## Verdict

**Fix first (approve with fixes).** There is no bypass under the default policy. Every range in the plan
table is present and correct. Version mismatch, the metadata lock (including embedded forms), the precedence
of `block_networks`, the fail-closed `is_global` fallback and the M2 regression ids all behave as specified.
Two cheap should-fix items make the code fail open or parse loosely (S1, S2). One should-fix needs a
contract decision (S3).

## Verification

| Command | Result |
|---|---|
| `uv run ruff check . && uv run ruff format --check . && uv run mypy --strict && uv run pytest` | all pass; 256 tests (198 in `test_ip.py`) |
| `uv run --python 3.10 pytest -q tests/test_ip.py` (3.10.22) | 198 passed |
| `uv run --python 3.14 pytest -q tests/test_ip.py` | 198 passed |
| Probe script on 3.10.22 and 3.13.18 (`ip_block_reason`, `embedded_ipv4`, `parse_ip_literal`) | outputs identical across versions |
| Python `socket.getaddrinfo` / `httpx.URL` differential probes | see S4 |

Unverified: older 3.10.x patch releases from before the `is_global` backport (see N2). The CI matrix was
not run.

## Contract conformance (checked, OK)

- BLOCKED_TABLE matches the plan's IPv4 (15) and IPv6 (18) lists exactly (`_ip.py:38-74`).
- METADATA_NETWORKS matches ARCHITECTURE 4.2 (`_ip.py:26-34`).
- Precedence matches steps 1 to 8 (`_ip.py:143-186`): metadata, then block, then embedded recursion (same
  lists, IPv4 only, so no deep recursion), then allow, then table, then `is_global`.
- Embedded extraction matches 4.3: NAT64 /96 low 32 bits; local-use /48 bytes 6,7,9,10 (skips the u-octet)
  plus the low 32 bits; 6to4 bytes 2 to 5; Teredo server bytes 4 to 7 and client low 32 XOR 0xff; SIIT and
  compat low 32 bits.
- Compat exclusion of `::` and `::1` (`_ip.py:138`): no hole under the default policy. `::2` gives
  `embeds 0.0.0.2: unspecified`, `::0.0.0.1` equals `::1` (loopback), `::127.0.0.1` gives
  `embeds 127.0.0.1`, `::169.254.169.254` gives the metadata reason, and `::8.8.8.8` hits the `::/96` table
  entry. RFC 4291 also excludes `::` and `::1` from IPv4-compatible. The only effect is described in N1.
- Metadata: `allow_networks=[169.254/16]`, `[fd00::/8]`, `[168.63.129.16/32]` and embedded forms
  (`64:ff9b::a9fe:a9fe`, `::ffff:0:a9fe:a9fe`, `2002:a9fe:a9fe::`) are all still blocked.
- `parse_ip_literal`: the legacy forms (octal, hex, uppercase `0X`, 1 to 4 parts, per-width overflow,
  trailing dot, empty parts, `0x`, `08`) behave as 4.4 requires. Unicode digits are rejected by `re.ASCII`
  before `int()`. `+`, `-` and `_` are rejected. Very long hex is linear. Very long decimal raises
  `ValueError` because of the int digit limit, which is acceptable.
- Every test the plan names exists with its exact name and ids, including the M2 regression ids
  `nat64-metadata`, `nat64-loopback` and `6to4-metadata`. Each has a requirement docstring and none is
  vacuous.

## Findings

### S1 (should-fix): non-network `block_networks` elements fail open silently; a bare network hangs

`_ip.py:87-92`, `_ip.py:184-185`. `_in_network` returns `False` for anything that is not an
`IPv4Network`/`IPv6Network`. `ip_block_reason` is public, and LESSONS M2 shows users write CIDRs as strings.

```
ip_block_reason("8.8.8.8", block_networks=["8.8.8.0/24"])            -> None   (block ignored)
ip_block_reason("8.8.8.8", block_networks=IPv4Network("8.8.8.0/24")) -> None   (iterates the hosts)
```

A bare `IPv4Network("10.0.0.0/8")` makes `tuple()` materialise 16M addresses (CPU and memory DoS), and the
result still fails open. The same mistake in `allow_networks` fails closed, which is harmless.

Fix: in `ip_block_reason`, normalise each element. Either accept `str` through
`ip_network(x, strict=False)` and raise `TypeError` for anything else, or raise `TypeError` for any
non-`IPv4Network`/`IPv6Network` element. Also reject a bare network passed as the iterable itself.
Test: `test_block_networks_rejects_non_network_elements` (str gets converted or raises; a bare network
raises `TypeError`; nothing ever returns `None` silently).

### S2 (should-fix): the numeric-part regex accepts a trailing newline and `int()` strips it

`_ip.py:196`, `_ip.py:238`, `_ip.py:245`. `^...$` matches before a final `\n`, and `int()` strips
whitespace, so:

```
parse_ip_literal("127.0.0.1\n")  -> IPv4Address('127.0.0.1')
parse_ip_literal("127\n.0.0.1")  -> IPv4Address('127.0.0.1')
parse_ip_literal("0x7f\n.1")     -> IPv4Address('127.0.0.1')
```

glibc `getaddrinfo` rejects these strings. This is not a classification bypass, because the computed
address is classified. It is a parser differential that breaks the spec regex, and later host and pattern
logic in MS3 may treat the same string differently.
Fix: use `_NUMERIC_PART_RE.fullmatch(p)` with the pattern `(?:0x[0-9a-f]*|[0-9]+)`, or anchor it with
`\Z`. Test: add `pytest.param("127.0.0.1\n", ...)` and `"127\n.0.0.1"` to
`test_parse_rejects_malformed_numeric` (expect `ValueError`) or to `test_parse_returns_none_for_names`.
Pick one and document it.

### S3 (should-fix, decision needed): local-use NAT64 `/56` and `/64` layouts are not read

`_ip.py:126-129`. RFC 8215 allows operators to deploy any RFC 6052 length of at least /48 inside
`64:ff9b:1::/48`, namely /48, /56, /64 and /96. Only the /48 and /96 readings are implemented, which matches
ARCHITECTURE 4.3. When a user allows `64:ff9b:1::/48` and runs a /64 NAT64:

```
ip_block_reason("64:ff9b:1:808:a:0:100:0", allow_networks=[IPv6Network("64:ff9b:1::/48")]) -> None
# /64 reading (bytes 9..12) = 10.0.0.1; checked readings are 8.8.10.0 and 1.0.0.0, both public
```

This is opt-in only. The default policy blocks the whole /48. It does reproduce the M2 bug class
("allowing a translation prefix unlocks what it translates to"). With a zero suffix, metadata
`.254` targets are accidentally caught by `240/4` or `0/8`, but private targets are not.
Fix: amend ARCHITECTURE 4.3 and the plan to add the /56 reading (bytes 7, 9, 10, 11) and the /64 reading
(bytes 9 to 12) for `64:ff9b:1::/48`, then extend `embedded_ipv4`. Test: `test_embedded_ipv4_extraction`
ids `nat64-local-56` (`64:ff9b:1:80a:0:1:0:0`, which contains 10.0.0.1) and `nat64-local-64`
(`64:ff9b:1:808:a:0:100:0`, which contains 10.0.0.1), plus a case `nat64-local-64-rfc1918` in
`test_embedded_ipv4_is_classified_even_when_prefix_allowed`.

### S4 (should-fix, MS3 follow-up rather than an MS2 defect): fullwidth digits resolve to an IP

`parse_ip_literal("１２７.０.０.１") -> None`, but Python `socket.getaddrinfo("１２７.０.０.１", 80)` returns
`127.0.0.1` because the idna codec's nameprep applies NFKC. `httpx.URL` rejects this host, and it maps
`127。0。0。1` to `127.0.0.1` itself. The resolved address is still classified, so this is not a bypass of
`ip_block_reason`. It is a host-level differential for allow/block host patterns.
Fix (MS3): run IDNA/UTS46 normalisation of the host before `parse_ip_literal`, or apply NFKC and re-check
for non-ASCII numeric-looking input and raise. Test in MS3:
`test_policy.py::test_fullwidth_digit_host_is_treated_as_ip`.

### N1 (nit): allowing `::/96` (or `::/0`) unlocks `::1` and `::`

`_ip.py:138`. `ip_block_reason("::1", allow_networks=[IPv6Network("::/96")]) -> None`. This is
RFC-correct (`::1` is not IPv4-compatible) and consistent with "allow exempts the address itself". It is
still undocumented drift from ARCHITECTURE 4.3, which lists `::/96` without exceptions.
Fix: document the exclusion in 4.3. Optionally treat `::1/128` and `::/128` as non-allowable. Test:
`test_compat_excludes_unspecified_and_loopback` asserts `embedded_ipv4(::1) == ()`,
`embedded_ipv4(::2) == (0.0.0.2,)`, and pins the chosen allow behaviour.

### N2 (nit): the "identical across 3.10..3.14" claim depends on the stdlib patch level

`_ip.py:36-37`. Some reserved IPv6 space falls through to `is_global`: `2001:2::/48` benchmarking (blocked),
the rest of `2001::/23`, and `100:0:0:1::/64` (RFC 9780, allowed). This matched on 3.10.22 and 3.13.18, but
`is_global` semantics changed in the 2024 security backports, so older 3.10.x/3.11.x patch releases may
differ. Fix: add `2001:2::/48` (benchmarking) and `2001::/23` (IETF protocol assignments; place it after
the more specific entries, or keep it reason-only) to the table if full determinism is wanted, or soften the
comment. Test: `test_blocked_ipv6[benchmarking-2001-2]`.

### N3 (nit): an IPv6-form `block_networks` entry never matches mapped addresses

`ip_block_reason("::ffff:8.8.8.8", block_networks=[IPv6Network("::ffff:0:0/96")]) -> None`, because step 1
unwraps first. This fails open with respect to user intent. Fix (MS3 policy validation): convert
`::ffff:0:0/96`-contained networks to IPv4 or reject them.

### N4 (nit): a test depends on CPython's error text

`tests/test_ip.py:393` matches `"invalid literal"`, which is the message of CPython `int()`. Raise a project
`ValueError` in `_parse_ipv4_part` (wrap `int()`) and match that message instead.

### N5 (nit): weak keywords in tests

`tests/test_ip.py:18` expects `"metadata"` for the plan's link-local case, which is correct but means
link-local has no separate keyword. `tests/test_ip.py:52` (`teredo`) expects `"reserved"`, which comes from
the XOR'd client `255.255.255.254` rather than the Teredo prefix. Consider asserting
`reason.startswith("embeds ")` for the Teredo case so the test states its intent.

## Proposed failing tests (not added; reviewer owns no test paths)

```python
def test_block_networks_string_does_not_fail_open():
    with pytest.raises((TypeError, ValueError)):
        assert ip_block_reason("8.8.8.8", block_networks=["8.8.8.0/24"]) is not None  # currently None

@pytest.mark.parametrize("raw", ["127.0.0.1\n", "127\n.0.0.1"])
def test_parse_rejects_trailing_newline(raw):
    with pytest.raises(ValueError):
        parse_ip_literal(raw)   # currently returns 127.0.0.1

def test_nat64_local_64_layout_classified_when_prefix_allowed():
    r = ip_block_reason("64:ff9b:1:808:a:0:100:0", allow_networks=[IPv6Network("64:ff9b:1::/48")])
    assert r is not None and r.startswith("embeds 10.0.0.1")   # currently None
```

The first test should be adjusted to the chosen fix: either convert strings (and assert blocked) or raise.
