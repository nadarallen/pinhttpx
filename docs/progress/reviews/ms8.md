# MS8 review: end-to-end security suites (T8.1 to T8.5)

Branch `t3/pinhttpx-ms8` (head 7ffd4d7), base `t3/pinhttpx-ms7`. Verdict: **APPROVE WITH FIXES**.
M1 must be fixed before MS8 counts as done. M2 predates MS8 and needs an owner decision before release.

## Verification
| Check | Result |
|---|---|
| ruff check, ruff format --check, mypy --strict | pass |
| pytest --cov=pinhttpx --cov-fail-under=90 (3.13.18), twice | 1369 passed both times, coverage 96.74 % |
| plain pytest (3.13), five runs | 1369 passed each |
| pytest (3.10.22), one run with coverage | 1369 passed |
| pytest (3.14.10), four runs | runs 1 and 3 had failures (1 and 2 tests), runs 2 and 4 passed |

All plan matrix rows and named tests exist (A 36, B 16 plus the RFC 9780 row, C 7, D 9, E 8+2, F 9, G 7+1,
H 7, I 8, J 50+3, K 3; T8.2 to T8.5 names all collected). No row is missing or renamed. No xfail anywhere.

## Mutation checks (scratch copy, network namespace with loopback only; baseline 578 passed)
| Mutation | Result |
|---|---|
| address check removed | 364 fail |
| only the first resolved address checked | 13 fail |
| metadata list removed | 30 fail |
| RFC 9780 entry removed | 4 fail |
| embedded IPv4 check removed | 27 fail |
| address check only on the first connection | rebinding suite: 6 fail |
| dial the hostname, not the IP | 191 fail |
| TLS verification off / hostname check off | 9 / 6 fail |
| deadline disabled | 21 fail |
| start_tls stream not wrapped | 1 fail (sync; async is also covered by fail_after) |
| deadline read clamp removed | 2 fail |
| per-request check removed | 110 fail |
| HEAD no-body rule removed | 3 fail |
| `is_global` fallback removed | survives the five MS8 suites (test_ip.py not run for this one) |
| `max_redirects + 5` | survives `test_redirect_count_capped` (m4) |

Blocked rows are not vacuous for the mechanisms above.

## Findings

### M1 (major): the suite is not green on Python 3.14
`tests/test_transport.py:485`. The filter is `ignore:Exception ignored in.*`. Python 3.14 words the message
`Exception ignored while finalizing generator <async_generator ...>`, so it does not match.
`test_pool_reusable_after_abort[trio]` then fails with an ExceptionGroup of 4 unraisable warnings (GC timing
dependent; seen in 2 of 4 full runs). The MS8 "done when" requires 3.10 and the newest Python.

In the same 3.14 runs, `tests/test_tls.py:139` `test_tls_streams_are_deadline_wrapped[asyncio]` failed once
with 1.93 s against a 1.5 s limit. Eight isolated repeats took 1.01 to 1.04 s. Cause unverified.

The filter is also wider than its comment: on 3.10 to 3.13 it hides every "Exception ignored in" report in that
test, including unclosed-socket finalizers. Proposed:
```
ignore:Exception ignored (in|while finalizing generator).*(Response\.aiter_stream|PoolByteStream|HTTP11Connection).*:pytest.PytestUnraisableExceptionWarning
```
(regex not run). `filterwarnings` applies only while this test runs, so a later GC can still report the
generators in another test; a `gc.collect()` at the end of the test would pin that down.

### M2 (major, predates MS8): async pool wedges after deadlines under contention (preflight F1)
`src/pinhttpx/_transport.py:459`. Probe on this head (asyncio, 5 connections, 10 concurrent requests, hanging
server, `total_timeout=0.3`, 3 rounds, then a healthy server): in 3 of 6 runs the next request raised
`TotalTimeoutError` with 5 connections still held. MS8 never runs contention, so T8.4 avoids F1 rather than
exercising it. There is no xfail, and no mention in ARCHITECTURE, THREAT_MODEL, decisions or TASKS.md.
Failure scenario: a slow remote host makes a shared async client fail until it is recreated.
Proposed failing test (flaky by nature, loop several rounds):
`test_pool_recovers_after_contended_deadlines[asyncio|trio]`: the scenario above, assert the final GET is 200.
Decision needed: the semaphore from the preflight (an ARCHITECTURE section 5 change), or a documented risk
with a non-strict xfail.

### m3 (minor): part of the warning is our own unclosed generator
`src/pinhttpx/_transport.py:323`. `_AsyncBody.__aiter__` never closes `stream = self._resp.aiter_stream()`.
A trio probe on 3.14 reported 4 unclosed generators; adding `await stream.aclose()` before `self.aclose()`
removed the `Response.aiter_stream` one and left 3 inside httpcore. The test comment attributes all of it to
httpcore PR #1119 (the PR itself was not checked). Pool slots were not lost in this test.
Failing test: under trio, abort on the size cap, `gc.collect()`, assert no warning names `Response.aiter_stream`.

### m4 (minor): redirect cap test does not prove the cap
`tests/test_bypass_matrix.py` `test_redirect_count_capped` scripts 10 responses with `max_redirects=3`, so any
cap below 10 passes. Fix: script exactly `loop_resp * (policy.max_redirects + 1)`, so an extra hop hits EOF
instead of `TooManyRedirects`.

### m5 (minor): plain `uv run pytest` does not enforce coverage
`pyproject.toml:95`. `fail_under` under `[tool.coverage.report]` applies only when `--cov` is passed; plain
pytest collects no coverage. The plan says "from this milestone on, pytest runs with --cov=pinhttpx
--cov-fail-under=90", and AGENTS.md's acceptance command is plain `uv run pytest`. Fix: add `--cov=pinhttpx` to
`addopts` (or change AGENTS.md and the plan to the explicit command).

### Nits
- `100:0:0:1::/64` is correct: both ends blocked, `100:0:0:2::` not caught, `100::/64` unchanged. The IPv6 list
  in IMPLEMENTATION_PLAN.md line 247 and matrix B do not mention it.
- Redirect IDs come out as `<target>-<code>`, the plan says `<code>-<target>`.
- Timing margins: header, body, redirect and DNS tests expect about 1.0 s against 1.5 s. That is workable, but
  see the 1.93 s outlier; a loaded CI runner may need a wider margin.

## Unverified
`quality.sh` not run (the brief's acceptance commands were run directly). macOS and Windows not run. The RFC
9780 assignment was taken from the preflight research and not re-read (no network).
