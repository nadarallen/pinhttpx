# Review: MS3 hosts and policy (T3.1, T3.2)

Branch `t3/ms3-hosts-policy`, diff `git diff main HEAD` (commits c6ebcd5, c20b1dd).

**Verdict: approve with fixes.** IDNA, case, trailing-dot, UTS #46 dot and fullwidth handling are
correct for every request host `httpx.URL(...).raw_host` can produce. The metadata hostname check
cannot be bypassed through spelling: each variant either normalises to the set entry or fails closed.
`Policy` is frozen, uses slots, and is hashable; `dataclasses.replace`, `pickle` and `deepcopy` all
round-trip. The one real gap is that IP-literal entries in `blocked_hosts` are matched as strings
(M1 below).

## Verification

- `uv run pytest -q tests/test_hosts.py tests/test_policy.py`: 78 passed. All test names required by the
  plan are present. The full suite, ruff, format and mypy were reported green and not re-run here.
- Probe script (scratch, not committed) using Python 3.13 and httpx 0.29.0. Each row shows the
  `raw_host` httpx yields, then what `normalize_host` returns, then what `host_denial` returns:

| URL | raw_host | normalised | denial (blocked_hosts=["127.0.0.1","::1"]) |
|---|---|---|---|
| `http://METADATA.GOOGLE.INTERNAL./` | `metadata.google.internal.` | `metadata.google.internal` | cloud metadata hostname |
| `http://metadata。goog/`, `http://metadata．goog/` | `metadata.goog` | `metadata.goog` | cloud metadata hostname |
| `http://metadata.goog../` | `metadata.goog..` | ValueError | invalid IDNA host (fails closed) |
| `http://xn--metadata-.goog/` | same | ValueError | invalid IDNA host (fails closed) |
| `http://BÜCHER.EXAMPLE./` | `xn--bcher-kva.example.` | `xn--bcher-kva.example` | ok |
| `http://0x7f.1/` | `0x7f.1` | `0x7f.1` | **None** |
| `http://2130706433/` | `2130706433` | `2130706433` | **None** |
| `http://[0:0::1]/` | `0:0::1` | `0:0::1` | **None** |
| `http://[::FFFF:127.0.0.1]/` | `::FFFF:127.0.0.1` | `::ffff:127.0.0.1` | **None** |
| `http://metad%61ta.google.internal/` | kept verbatim | kept verbatim | None |
| `http://ｍｅｔａｄａｔａ.goog/` | httpx InvalidURL | — | — |

## Findings

### M1 (major): IP-literal entries in `blocked_hosts` miss other spellings of the same address

`src/pinhttpx/_hosts.py`, `normalize_host` (ASCII path) and its IPv6-marker branch. IP literals pass
through as strings, and `host_matches` compares strings, so a user who blocks one address in
`blocked_hosts` is bypassed by any other spelling of that address:

```python
p = Policy(blocked_hosts=["127.0.0.1"])
[p.host_denial(h) for h in ["0x7f.1", "2130706433", "127.1", "0177.0.0.1"]]  # all None
Policy(blocked_hosts=["::1"]).host_denial("0:0::1")            # None
Policy(blocked_hosts=["[::1]"]).host_denial("::1")             # None: the bracketed pattern never matches
```

httpx passes the legacy forms through to `raw_host` unchanged (see the table), and the backend then
dials what `parse_ip_literal` computes. Non-public addresses are still caught by the address-level
check, so the practical exposure is a *public* address that the user tried to block by host. That
still breaks the "blocked_hosts cannot be bypassed by spelling" property that M1 of the prototype
lessons exists to protect. The same problem makes `allowed_hosts` IP entries fail closed in a
confusing way (`allowed_hosts=["127.0.0.1"]` denies `127.1`).

The plan text ("ASCII IP literals ... pass through unchanged") also describes a `parse_ip_literal`
check that `normalize_host` never makes for non-IPv6 hosts. As a result, `1.2.3.4.5` and
`*.127.0.0.1` are accepted as names or patterns.

Suggested minimal fix, which needs a one-line ARCHITECTURE §4.1 amendment from "leave IP literals
unchanged" to "canonicalise IP literals": in `normalize_host`, after strip and trailing-dot removal,
call `parse_ip_literal`. If it returns an address, return its canonical form: `str(ip)`, with
IPv4-mapped addresses unwrapped to match `ip_block_reason`, and any zone kept or dropped
consistently. If it raises, let the `ValueError` propagate (this fails closed). In
`normalize_pattern`, reject a wildcard whose suffix is all-numeric. A simpler alternative is to
reject IP-literal patterns in `allowed_hosts` and `blocked_hosts` with a `ValueError` that points to
`block_networks`.

Proposed failing test (`tests/test_policy.py`):

```python
@pytest.mark.parametrize("url", ["http://0x7f.1/", "http://2130706433/", "http://127.1/",
                                 "http://[0:0::1]/", "http://[::ffff:127.0.0.1]/"])
def test_blocked_hosts_ip_literal_matches_all_spellings(url: str) -> None:
    p = Policy(blocked_hosts=["127.0.0.1", "::1"])
    host = httpx.URL(url).raw_host.decode("ascii")
    assert p.host_denial(host) == "host is in blocked_hosts"
```

(`[::ffff:127.0.0.1]` matches `127.0.0.1` only if canonicalisation unwraps IPv4-mapped addresses.
Document whichever choice is made.)

### m1 (minor): `total_timeout` given a huge int raises `OverflowError`, not `ValueError`

`src/pinhttpx/_policy.py`, `float(total_timeout)`. `Policy(total_timeout=10**400)` raises
`OverflowError: int too large to convert to float`. ARCHITECTURE §3.1 requires a `ValueError` that names
the field.

Fix: wrap the conversion in `try/except OverflowError` and raise `ValueError("total_timeout ...")`.

Test: `pytest.raises(ValueError, match="total_timeout")` with `Policy(total_timeout=10**400)`.

### m2 (minor): percent-encoded hosts are accepted as names

`http://metad%61ta.google.internal/` reaches `host_denial` as `metad%61ta.google.internal` and is
allowed. Today the system resolver does not percent-decode, so the name cannot reach metadata. But a
custom or future resolver that decodes would turn this into a metadata bypass, and there is no
legitimate reason for `%` in a DNS name.

Fix: in `normalize_host`, raise `ValueError` for `%` outside the IPv6 zone-ID branch.

Test: `Policy().host_denial("metad%61ta.google.internal") == "invalid IDNA host"`.

### n1 (nit): scheme entries are not syntax-checked

`Policy(allowed_schemes=["http:"])` and `["ht tp"]` are accepted. They never match, so the effect is
fail-closed, but it is a silent misconfiguration. Consider validating against `[a-z][a-z0-9+.-]*`.

### n2 (nit): equality depends on the order of host and network entries

`Policy(blocked_hosts=["a","b"]) != Policy(blocked_hosts=["b","a"])`, and duplicates are kept. This
follows the contract (`tuple`), so it is acceptable. Mention it in the docstring, or sort and
deduplicate the entries.

### n3 (nit): misleading denial reason

A malformed IPv6 literal, or the whitespace/control-character rejection, is reported as `"invalid IDNA
host"`. This fails closed, but the reason string is misleading. The precedence is fine.

## Checked and fine

- Wildcard matching: `*.example.com` does not match `evilexample.com` or `example.com.evil.net`, and does
  not match the apex.
- Malformed patterns are rejected: `*.*.a`, `*..a`, `*.a..`, `*.[::1]`, and wildcards written with mapped
  dots.
- `*.a.` normalises to `*.a`.
- Zero-width characters and soft hyphens are mapped out by UTS #46, so a host built with them normalises
  to the metadata name and is denied (fail-closed direction).
- U+FE52 and U+2024 raise `ValueError`, and httpx rejects them anyway.
- `Policy`: slots (no `__dict__`), `FrozenInstanceError` on assignment, equal hashes for equal
  arguments (port order does not matter), bool rejected for every integer field, NaN and inf timeouts
  rejected, `allowed_ports=[]` means "no port" (fail-closed).
- `effective_port` matches the plan. `Policy` is exported in `__all__`, and the signature matches
  ARCHITECTURE §3.1 exactly.
