# Review: MS5 network backend (T5.1, T5.2, T5.3)

- Branch: `t3/ms5-network-backend`, HEAD `9b679e2` (diff `main..HEAD`)
- Scope: `src/pinhttpx/_backend.py`, `tests/test_backend.py`, exports, plan/changelog ticks
- Mode: lean adversarial security review. httpcore 1.0.9.

## Verdict

**Approve with fixes.** There is no SSRF bypass: every socket goes to an IP literal that
`Policy.address_denial` has checked, the whole answer set is checked before the first dial, and
exception handling fails closed. One resource-hygiene bug (minor) and some test gaps should be fixed
before MS6 builds on this.

## Verification performed

- `uv run --offline pytest tests/test_backend.py -q`: 75 passed. The full suite was not rerun, at the
  coordinator's request; the developer reported 520 passed.
- `git diff main HEAD` privacy grep for home paths and emails: clean.
- A standalone reproducer for finding m1 (below) was run against a real local TCP listener.

## Adversarial checks with no finding

| Attack / concern | Result |
|---|---|
| Second resolution / rebinding | One `resolve_bounded[_async]` call per `connect_tcp`. The inner backend only receives `str(ip)` from `validate_addresses`. Stock httpcore backends pass numeric hosts to `getaddrinfo`, so there is no DNS. |
| Mixed / split answers | `validate_addresses` checks every entry before it returns, and the backend dials only afterwards. Tests `test_split_answer_blocked` and `dials == []` cover this. |
| IP literals, legacy and Unicode spellings | `_prepare_host` applies `normalize_host` (UTS #46/NFKC) and then `parse_ip_literal`. The literal skips DNS, and the parsed value is what gets dialled. Fullwidth, ideographic-dot and fullwidth-hex forms are tested. |
| IPv4-mapped answers or literals | Unwrapped before classification. The dial target is the unwrapped IPv4 text. |
| Scoped IPv6 | The zone is stripped by `coerce_ip` before classification and dialling. Link-local is denied by default. If a user allows `fe80::/10`, the zone is lost when dialling, which is a functional limit, not a bypass. |
| Resolver returning odd types | A bare `str` is iterated per character and every character is unparseable, so it is blocked. `int` and packed `bytes` go through `ip_address` and are classified. Other types raise `TypeError`, which fails closed. |
| Parser differential with `getaddrinfo`/`inet_aton` | Not exploitable. Even when glibc reads a name as numeric, the result is a resolver answer and is still classified. |
| Fail-open exceptions | Only `ConnectError` and `ConnectTimeout` from the inner dial are swallowed, and then only to try the next address that has already been validated. Everything else propagates. |
| Deadline | `check()` runs before resolution and before each attempt. Resolve and connect timeouts are clamped. `read`, `write` and `start_tls` check and clamp, and the stream returned by `start_tls` is re-wrapped. Sync and async paths are the same. |
| SNI / `server_hostname` | Passed through untouched. httpcore `_connect` supplies `sni_hostname or origin.host`, so the original hostname is used, not the IP. The `sni_hostname` extension is MS6's job (T17). TLS end-to-end testing is deferred to MS8 `test_tls.py` (unverified here). |
| Unix sockets | Both backends raise `BlockedRequestError` unconditionally. |
| Sync/async divergence | None found. The two connect functions are line-for-line twins. |

## Findings

### m1 (minor): `DeadlineStream.start_tls` leaks the TCP socket when the deadline has expired

`src/pinhttpx/_backend.py:114` (sync) and `:149` (async). `_deadline_timeout()` raises
`TotalTimeoutError` before the inner `start_tls` is called. Stock httpcore streams close themselves when
their own `start_tls` fails, but `httpcore._sync.connection.HTTPConnection._connect` has no cleanup around
`stream.start_tls(...)`. So when the deadline expires between the TCP connect and the TLS handshake, the
raw socket is never closed. It is left to the garbage collector, which emits a `ResourceWarning`; the
project's `filterwarnings = error` can turn that into flaky MS8 timeout tests. Holding the socket open
also defeats the purpose of the deadline.

Reproducer (run): open a local listener, `connect_tcp("127.0.0.1", port)` under `Deadline.start(0.05)`,
sleep 0.1 s, then call `start_tls`. The result is `TotalTimeoutError`, and
`stream.get_extra_info("socket").fileno() != -1` stays true. Output: `raw socket still open after failed
start_tls: True` plus `ResourceWarning: unclosed <socket.socket ...>`.

Fix: close the inner stream when the pre-check fails (and optionally on any exception from the inner
`start_tls`, to keep the stock behaviour):

```python
try:
    _, clamped = _deadline_timeout(timeout)
except BaseException:
    self._inner.close()          # await self._inner.aclose() in the async twin
    raise
```

Proposed failing test (sync and async):
`test_start_tls_after_expiry_closes_inner_stream`. Use a `_RecordingStream` under an expired deadline:
`start_tls` raises `TotalTimeoutError`, `inner.tls_calls == []` and `inner.closed is True`.

### m2 (minor, test gap): the resolve timeout is not proven to be clamped to the deadline

`src/pinhttpx/_backend.py:184-190` / `:247-258`. `test_connect_timeout_clamped_to_deadline` dials a
literal (`93.184.216.34`), so the resolver path's `resolve_timeout` is never checked, and
`test_deadline_checked_before_each_attempt` checks attempts only. A regression that passed `timeout`
instead of `resolve_timeout` would not be caught. Proposed test:
`test_resolution_timeout_clamped_to_deadline[sync|asyncio|trio]`. Monkeypatch
`pinhttpx._backend.resolve_bounded` (and `_async`) with a recorder, set a deadline 5 s ahead, advance 3.5 s,
call `connect_tcp("name.test", 80, timeout=10)`, and assert that the recorded timeout is `1.5`.

### m3 (minor, test gap): no test for `start_tls` / `write` after expiry on the sync stream, or for passing `start_tls` errors through

`test_read_after_expiry_raises_total_timeout` covers only `read` on the sync stream. Add
expiry cases for `write` and `start_tls` (the second also covers m1).

### n1 (nit): misleading block reason for non-numeric malformed hosts

`src/pinhttpx/_backend.py:48-55`. Every `ValueError` from `normalize_host` is reported as
`reason="malformed numeric host"`, including invalid IDNA (`xn--a.example`, which the test pins),
`%` in the host and control characters. This only matters if the backend is used without `SafeTransport`,
because the transport's `host_denial` runs first. Suggestion: use `"invalid host"` for failures that are
not numeric, or document the current reason. This is also a small drift from plan T5.3 step 2, which
calls `parse_ip_literal(host)` on the raw host. The normalize-first order is the safer choice and should
be noted in the plan.

### n2 (nit): connect budget scales with the answer count when there is no total deadline

Each attempt gets the full `timeout` (as the spec requires). With `Policy(total_timeout=None)` and an
attacker-controlled DNS zone that returns many blackholed public IPs, the connect phase can last
`N x connect_timeout`. The default `total_timeout=30.0` bounds this. You could cap the number of attempts
or document the behaviour; no change is required for MS5.

## Contract check

The signatures match ARCHITECTURE 3.3 and plan T5.1–T5.3. All test names the plan requires are present.
The exports are added to `__all__`. No private `httpx._*`/`httpcore._*` imports were added, and no new
dependencies.
