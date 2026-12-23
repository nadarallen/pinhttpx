# MS7–MS11 preflight research

- Researched 2026-12-23 against commit `f2f9a58`. Unless a line gives another date, sources were read that day.
- "Local probe" means a throwaway script run in the existing environment (Python 3.13.18, httpx 0.29.0,
  httpcore 1.0.9, anyio 4.16.0). Nothing was installed and no source was changed.
- Baseline on this commit: `pytest` 720 passed.

## 1. Main findings

| # | Finding | Hits | Severity |
|---|---|---|---|
| F1 | `total_timeout` can permanently leak slots in the async connection pool (httpcore bug, no released fix) | MS7, MS8 | High |
| F2 | httpx through 0.29.0 has an unpatched decompression-bomb CVE. Our default policy blocks it; the opt-out does not | MS7, MS9 | High for opt-out users |
| F3 | Importing FastAPI's `TestClient` fails under our `filterwarnings = ["error"]` | MS9 | Blocks T9.1 as written |
| F4 | Python 3.10 is end-of-life, and 3.15 is stable but missing from the matrix | MS8, MS10 | Decision needed |
| F5 | Two dependency floors admit versions with known vulnerabilities (`idna`, and `h11` through `httpcore`) | MS7 or MS11 | Medium |
| F6 | `100:0:0:1::/64` is classified as public | MS8 | Low |
| F7 | Assigning `client.headers = {...}` silently drops `Accept-Encoding: identity` | MS7 | Low, fails closed |

### F1. Async pool slots leak when the deadline fires under contention

**Upstream.** httpcore [#1093](https://github.com/encode/httpcore/issues/1093) (2026-07-13, open): requests
cancelled while the pool is contended leave connections that are never reclaimed. Eventually every request
fails with `PoolTimeout`. Fix [PR #1099](https://github.com/encode/httpcore/pull/1099) (2026-07-25) is
unmerged. The latest release is still
[1.0.9](https://github.com/encode/httpcore/releases/tag/1.0.9) (2025-04-24).

**Why it affects us.** ARCHITECTURE §5 runs `handle_async_request` under `anyio.fail_after(remaining)`, so an
expiring deadline cancels the request inside the pool. A slow target can cause this without the caller
cancelling anything.

**Local probe.** `SafeAsyncTransport` on asyncio, 5 connections, 10 concurrent requests, a hanging local
server, `total_timeout=0.3`, 3 rounds. The server then became healthy and the pool was left to settle for 1 s.

| Trigger | Setup | Stuck slots per run (of 5) | Runs where the next request failed |
|---|---|---|---|
| Deadline | As shipped | 5, 1, 0, 5, 1, 3, 0, 1 | 2 of 8 |
| Deadline | Semaphore of `max_connections` around the whole request | 0 in all runs | 0 of 8 |
| Caller's `task.cancel()` | As shipped | 5, 5, 5, 5 | 4 of 4 |
| Caller's `task.cancel()` | Same semaphore | 5, 5, 5, 5 | 4 of 4 |

- With concurrency equal to the connection limit, no slots leaked (2 runs).
- With per-phase httpx timeouts instead of the deadline, no slots leaked (2 runs).
- Removing the outer `fail_after` is not a reliable fix: one of two runs still leaked 2 slots.
- PR #1099 says scope-based cancellation is unaffected. The probe contradicts that for our deadline path.
- Not tested: trio, the sync transport, or a semaphore implemented inside the transport.

**Suggested handling.** Gate the async transport with an `anyio` semaphore sized to `max_connections`. Acquire
it under the deadline and release it when the response closes, so requests never queue inside httpcore. Add a
regression test. Document caller cancellation as an upstream limitation. This changes ARCHITECTURE §5, so it
needs coordinator approval first. The gate must keep `PoolTimeout` behaviour for `timeout.pool`.

**Related open pool bugs:**
- [#1110](https://github.com/encode/httpcore/issues/1110) (2026-09-12): the pool can close a connection already
  assigned to a queued request. Reported with the threaded sync pool; the request hangs until its read timeout,
  which our deadline bounds.
- [PR #1108](https://github.com/encode/httpcore/pull/1108) (2026-09-08): sync deadlock when an abandoned
  response stream is garbage-collected. Always close streams in tests and examples.
- [#1115](https://github.com/encode/httpcore/issues/1115) (2026-09-17): an interrupted `aclose()` cannot be
  retried. `_AsyncBody` already shields its error-path close.
- [PR #1000](https://github.com/encode/httpcore/pull/1000) (merged 2025-10-13, unreleased): 1.0.9 compares
  `max_keepalive_connections` with all connections, not only idle ones. T8.2's `max_keepalive_connections=0`
  still works, but do not assert exact idle counts for other values.

### F2. httpx decompression bomb, CVE-2026-142228

- [CVE-2026-142228 / GHSA-f8mw-528c-5fc8](https://osv.dev/vulnerability/CVE-2026-142228) (2026-12-02, CVSS 4.0
  score 8.2): all versions through 0.29.0 are affected, with no patched release.
- Proposed fixes [#3889](https://github.com/encode/httpx/pull/3889) (2026-12-03) and
  [#3909](https://github.com/encode/httpx/pull/3909) (2026-12-08, redirect bodies) are open.
- The maintainer said on 2026-12-08 that effort is focused on a redesign,
  [`hip`](https://github.com/encode/hip) ([#3905](https://github.com/encode/httpx/issues/3905)).
- **Default policy:** protected. The transport rejects any non-identity `Content-Encoding` before httpx
  decodes, on redirect hops too (`_response_header_error` in `src/pinhttpx/_transport.py`).
- **`reject_content_encoding=False`:** exposed, because `max_response_bytes` counts wire bytes. This is MS6
  finding m1, now with a CVE behind it.
- **Scanner gap:** an OSV query for PyPI `httpx` 0.29.0 did not return this CVE. Its record lists a Git range,
  not a PyPI package. A clean dependency audit therefore does not mean httpx is unaffected.

### F3. FastAPI `TestClient` now wants `httpx2`

- Starlette's `testclient` tries `httpx2` first and emits `StarletteDeprecationWarning` when it falls back to
  `httpx` ([source, 1.10.0](https://github.com/encode/starlette/blob/1.10.0/starlette/testclient.py),
  2026-10-24).
- Local probe with warnings as errors: `import fastapi.testclient` raises that warning.
- Simplest fix: test the example app with `httpx.AsyncClient(transport=httpx.ASGITransport(app=app))`. It is
  public httpx API and needs no dependency or warning filter. T9.1 names `TestClient`, so correct the plan.
- Adding `httpx2` as a dev dependency also works, but current releases need Python 3.11+
  ([PyPI](https://pypi.org/project/httpx2/2.18.1/), 2026-12-07).

### F4. Python versions

| Version | Status | Source |
|---|---|---|
| 3.10 | End-of-life 2026-10-01; 3.10.22 was the last release | [PEP 619](https://peps.python.org/pep-0619/) |
| 3.11–3.14 | Supported | [endoflife.date](https://endoflife.date/python) |
| 3.15 | Stable since 2026-10-09; 3.15.3 released 2026-12-08 | [endoflife.date](https://endoflife.date/python) |

- Current `fastapi`, `starlette`, `coverage` and `httpx2` need 3.11+, so `uv.lock` already carries older 3.10
  forks: `fastapi` 0.162.5, `starlette` 1.7.0, `coverage` 7.16.2 ([PyPI](https://pypi.org/project/fastapi/),
  2026-12-21).
- mypy's next release will not run on 3.10, and `--python-version 3.10` goes away in the first half of 2027
  ([changelog](https://github.com/python/mypy/blob/master/CHANGELOG.md), read 2026-12-23).
- httpx 0.29.0 supports 3.10+ and is tested up to 3.14
  ([release](https://github.com/encode/httpx/releases/tag/0.29.0), 2026-11-26). Its 3.15 support is unverified.
- uv 0.13+ picks 3.15 when no version is requested
  ([release](https://github.com/astral-sh/uv/releases/tag/0.13.0), 2026-10-09). Set the version explicitly in
  every CI job.

**Recommendation:** before 0.1.0, move to `requires-python = ">=3.11"` and test 3.11–3.15. Nothing is released
yet, so no users break. This changes NFR-04 and needs approval.

### F5. Dependency floors

| Dependency | Now | Proposed | Reason |
|---|---|---|---|
| `idna` | `>=3.7` | `>=3.15` | [CVE-2026-45409](https://osv.dev/vulnerability/GHSA-65pc-fj4g-8rjx) (2026-05-19): crafted input makes `idna.encode()` very slow. `_hosts.py` calls it on hosts that callers may take from users |
| `httpcore` | `>=1.0.5` | `>=1.0.9` | 1.0.9 pulls in the `h11` fix for [CVE-2025-43859](https://osv.dev/vulnerability/GHSA-vqfr-h8mv-ghfj) (2025-04-24): malformed chunked bodies accepted |
| `anyio` | `>=4` | `>=4.14.2` (optional) | [CVE-2026-63374](https://osv.dev/vulnerability/GHSA-82r6-8w77-94w6) (2026-09-18): IDNA 2003 host matching in TLS. We appear unaffected because httpcore receives the ASCII `raw_host` |

`idna` and `httpcore` floors are listed in ARCHITECTURE §8, so update that table in the same commit.

### F6. One gap in the IP table

- Every block in the IANA
  [IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/) and
  [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/) special-purpose registries (IPv6 file
  updated 2026-10-13) was sampled at three addresses through `ip_block_reason`.
- One block marked not globally reachable was allowed: `100:0:0:1::/64`, the dummy prefix from RFC 9780.
- `is_global` does not catch it either: [CPython #151749](https://github.com/python/cpython/issues/151749)
  (2026-06-19, open).
- Practical risk is low because the prefix should not route. Add it to the table and to matrix B in T8.1.

### F7. The `headers` setter resets defaults

Local probe: after `httpx.Client(headers={"Accept-Encoding": "identity"})`, running `client.headers = {"X-A": "1"}`
changes `Accept-Encoding` to `gzip, deflate`. Servers may then compress, and requests fail with
`UnsupportedContentEncodingError`. `SafeClient` should either override the setter or document this. Test it.

## 2. Versions and advisories

An OSV query of every version in `uv.lock` on 2026-12-23 returned no advisories. F2 is the known miss.

| Package | Locked | Latest (date) | Notes |
|---|---|---|---|
| [httpx](https://pypi.org/project/httpx/) | 0.29.0 | 0.29.0 (2026-11-26) | Drops Python below 3.10, exposes `FunctionAuth`. The [diff from 0.28.1](https://github.com/encode/httpx/compare/0.28.1...0.29.0) shows no transport or client API change |
| [httpcore](https://pypi.org/project/httpcore/) | 1.0.9 | 1.0.9 (2025-04-24) | Last commit on the default branch: 2025-10-13 |
| [anyio](https://github.com/agronholm/anyio/releases/tag/4.16.0) | 4.16.0 | 4.16.0 (2026-11-01) | Fixes a swallowed `Task.cancel()` and a socket leak in `connect_tcp()` on cancellation |
| [idna](https://github.com/kjd/idna/blob/master/HISTORY.md) | 3.22 | 3.22 (2026-12-10) | 3.19 rejects non-canonical A-labels; 3.20 moves to Unicode 18 |
| [certifi](https://osv.dev/vulnerability/GHSA-6q48-6c7w-9gw2) | 2026.11.20 | 2026.11.20 (2026-11-20) | Fixes CVE-2026-144304 (compromised emSign roots); fixed from 2026.10.18 |
| [h11](https://pypi.org/project/h11/) | 0.16.0 | 0.16.0 (2025-04-24) | Current |
| [h2](https://osv.dev/vulnerability/GHSA-6hr6-w5qg-qmwg) | not used | 4.4.1 (2026-08-03) | CVE-2026-71554 fixed in 4.4.1. HTTP/1.1-only avoids it |
| [pytest](https://github.com/pytest-dev/pytest/releases/tag/9.2.0) | 9.2.0 | 9.2.0 (2026-10-27) | See section 3 |
| [mypy](https://pypi.org/project/mypy/) | 2.4.1 | 2.5.0 (2026-12-16) | No need to upgrade mid-milestone |
| [ruff](https://pypi.org/project/ruff/) | 0.17.7 | 0.17.8 (2026-12-17) | Same |
| [twine](https://github.com/pypa/twine/blob/main/docs/changelog.rst) | 7.0.0 | 7.0.0 (2026-07-27) | Supports metadata 2.5 |
| [hatchling](https://github.com/pypa/hatch/releases/tag/hatchling-v1.33.0) | build only | 1.33.0 (2026-10-28) | Supports Python 3.15 |
| [uv](https://github.com/astral-sh/uv/releases/tag/0.14.0) | n/a | 0.14.0 (2026-12-17) | Content-addressed cache; rejects wheels with duplicate paths |

httpx [#3981](https://github.com/encode/httpx/issues/3981) (2026-12-22, open) reports an SSRF bypass through
decimal and hex IPv4 hosts. pinhttpx already blocks these; T8.1 covers them.

### `httpx2`: the maintained fork

- Pydantic started [`httpx2`](https://github.com/pydantic/httpx2) in May 2026 because httpx activity was
  limited. Latest: 2.18.1 (2026-12-07).
- Its [httpcore2 changelog](https://github.com/pydantic/httpx2/blob/main/src/httpcore2/CHANGELOG.md) lists
  fixes for the cancellation leak (2.6.0, 2026-07-14), the sync deadlock (2.4.0, 2026-06-11) and keep-alive
  counting (2.0.0). Not tested here.
- Its decompression bomb was fixed in 2.12.0
  ([CVE-2026-84382](https://osv.dev/vulnerability/GHSA-8xx6-hgc6-gc2m), 2026-09-08).
- It is a separate package with its own types, so switching changes pinhttpx's public contract. Keep httpx for
  0.1.0 and open an ADR on `httpx2` support straight after.

## 3. Test stack

- **No `pytest-asyncio` needed.** The suite uses anyio, and `pytest-asyncio` 2.0 is in alpha
  ([PyPI](https://pypi.org/project/pytest-asyncio/), 2026-11-13).
- **pytest 9.2 with anyio:** anyio before 4.15 crashes pytest at startup when warnings are errors
  ([4.15.0 notes](https://github.com/agronholm/anyio/releases/tag/4.15.0), 2026-09-02). The lock is fine. Use
  `anyio[trio]>=4.15` in the dev group.
- **pytest 9.2 breaking change:** `ids`, `indirect` and `scope` in `parametrize` are keyword-only
  ([release](https://github.com/pytest-dev/pytest/releases/tag/9.2.0), 2026-10-27). This matters for the T8.1
  matrix.
- **Unclosed async streams:** httpx ignores `PytestUnraisableExceptionWarning` in its own tests until httpcore
  [PR #1119](https://github.com/encode/httpcore/pull/1119) lands (2026-09-23, open). If MS8 hits it on a
  request-body write error, filter that one test only.
- **`slow` marker:** T8.4 uses `@pytest.mark.slow` and the config sets `--strict-markers`, but
  `pyproject.toml` registers no markers. Register it.

## 4. CI and release (MS10, MS11)

| Action | Version (date) | Commit SHA |
|---|---|---|
| [actions/checkout](https://github.com/actions/checkout/releases/tag/v7.0.1) | v7.0.1 (2026-07-20) | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| [astral-sh/setup-uv](https://github.com/astral-sh/setup-uv/releases/tag/v10.4.2) | v10.4.2 (2026-12-03) | `36300bab3f61b84e19f32b6bd26b7897f3c7e951` |
| [actions/upload-artifact](https://github.com/actions/upload-artifact/releases/tag/v7.0.2) | v7.0.2 (2026-10-07) | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| [actions/download-artifact](https://github.com/actions/download-artifact/releases/tag/v8.0.2) | v8.0.2 (2026-10-07) | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| [softprops/action-gh-release](https://github.com/softprops/action-gh-release/releases/tag/v3.0.6) | v3.0.6 (2026-12-13) | `76df9a0d4636bcedaa4271df5a97749b18adabf5` |

- None of these repositories has a published advisory covering the listed version.
- `softprops/action-gh-release` [v3.1.0](https://github.com/softprops/action-gh-release/releases/tag/v3.1.0)
  is four days old (2026-12-19) and reworks uploads. Simpler: run
  [`gh release create <tag> dist/* --verify-tag`](https://cli.github.com/manual/gh_release_create), so no
  third-party action holds `contents: write`.
- **Runner labels:** `ubuntu-latest` was due to finish moving to Ubuntu 26.04 by 2026-11-19
  ([#14748](https://github.com/actions/runner-images/issues/14748), 2026-09-17). `macos-latest` is macOS 26 and
  `windows-latest` is Windows Server 2025
  ([labels](https://github.com/actions/runner-images), read 2026-12-23). The plan's labels still work.
- **uv in CI:** pin a uv version of at least 0.13.4. Earlier versions trust a compromised CA
  ([CVE-2026-119327](https://osv.dev/vulnerability/GHSA-hq85-5cpj-mr62), 2026-10-20).
- **Release caching:** set `enable-cache: false` in `release.yml`. setup-uv v10 disables its cache
  automatically for `release` events but does not list tag pushes
  ([v10.0.0](https://github.com/astral-sh/setup-uv/releases/tag/v10.0.0), 2026-08-12).
- **twine:** use `uv run twine check --strict` so the locked version runs, not whatever `uvx` fetches.
- **Build backend:** set `requires = ["hatchling>=1.27"]`. The project uses the `license` string with
  a `license-files` array, and 1.27.0 (2024-11-26) is the first version that writes them as metadata 2.4 by
  default ([hatchling history](https://hatch.pypa.io/latest/history/hatchling/)).
- **PyPI trusted publishing:** out of scope under AGENTS.md and T11.1. If that changes, use
  [trusted publishing](https://docs.pypi.org/trusted-publishers/) with `gh-action-pypi-publish` 1.14.3 or later
  ([GHSA-5xjx-3w67-w9x9](https://github.com/advisories/GHSA-5xjx-3w67-w9x9), 2026-10-30).

## 5. Not verified

- The F1 semaphore was tested around client calls, not inside the transport, and only on asyncio.
- The suite was not run on Python 3.15, macOS or Windows.
- The `httpx2` and `httpcore2` fixes were read in the changelog, not tested.
- No build, `twine check` or workflow was run.

## Recommendations for the brief

1. **adopt** (approve the ARCHITECTURE §5 change first): gate `SafeAsyncTransport` with an anyio semaphore of
   `max_connections`, held until the response closes. Regression test: hanging server, concurrency at twice the
   limit, short `total_timeout`, several runs, then a healthy request returns 200.
2. **adopt**: raise floors to `idna>=3.15` and `httpcore>=1.0.9`, and update ARCHITECTURE §8 in the same commit.
3. **adopt**: in MS7, test that `client.headers = {...}` on `SafeClient` keeps `Accept-Encoding: identity`, or
   document that it does not.
4. **adopt**: cite CVE-2026-142228 in the `reject_content_encoding` docstring, README and SECURITY.md. State that
   the opt-out has no decoded-size limit.
5. **adopt**: add `100:0:0:1::/64` (RFC 9780) to the blocked table and to T8.1 matrix B.
6. **adopt**: test the FastAPI example with `httpx.ASGITransport`, not `TestClient`. Correct T9.1.
7. **adopt** (needs Allen's approval, changes NFR-04): `requires-python >=3.11`, CI matrix 3.11–3.15.
8. **adopt**: in MS10 and MS11, use the SHAs above, uv 0.13.4 or later, an explicit Python version per job, no
   cache in the release workflow, and `uv run twine`. Register the `slow` marker in MS8.
9. **consider**: replace `softprops/action-gh-release` with `gh release create`. Open an ADR on `httpx2` support
   after 0.1.0.
10. **ignore**: `pytest-asyncio`, HTTP/2, httpx 1.0 dev releases, and PyPI publishing for this sprint.
