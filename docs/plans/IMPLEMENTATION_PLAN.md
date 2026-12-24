# Implementation plan — pinhttpx

This is the handoff document for the implementing agent. Work **milestone by milestone, task by task, in
order**. Each task lists the files to create, the signatures, the behaviour, the unit tests to write (name and
what each asserts), the edge cases, and a definition of done.

Read these first:

- [../ARCHITECTURE.md](../ARCHITECTURE.md) holds the contract: signatures, precedence rules and the
  deadline model. If this plan and ARCHITECTURE disagree, ARCHITECTURE wins. Fix this plan in the same commit.
- [../THREAT_MODEL.md](../THREAT_MODEL.md)
- [../REQUIREMENTS.md](../REQUIREMENTS.md) gives the requirement IDs that tests cite.
- [LESSONS_FROM_PROTOTYPE.md](LESSONS_FROM_PROTOTYPE.md) lists what went wrong last time.

## Conventions

- **Acceptance command.** Run it from the repo root. It must pass before any task is ticked:

  ```bash
  uv run ruff check . && uv run ruff format --check . && uv run mypy --strict && uv run pytest
  ```

  `mypy` takes its file list from `pyproject.toml` (`src`, `tests`, `examples`). From milestone 8 on, `pytest`
  also enforces `fail_under = 90` (via `--cov=pinhttpx` in `addopts`).
- **Modes.** "Runs in all modes" means the test is parametrised over `mode ∈ {sync, asyncio, trio}` through
  the `mode` fixture (task T0.3).
- **No dial.** `dials == []` means the `RecordingBackend` injected as `inner` recorded no `connect_tcp` call.
  Every security test that expects a block must also assert that nothing was dialled.
- **Test IDs.** Use `pytest.param(..., id="...")` with the IDs shown in the matrices, so that a failure
  names the bypass.
- **Docstrings.** Each test has a one-line docstring naming the requirement or threat it covers, for
  example `"""FR-16 / T5"""`.
- **Commits.** Use one commit per task: `feat(<module>): <task id> <summary>` or `test: ...`. Never commit
  secrets, personal data or absolute local paths.
- **Ticking.** When a task's definition of done holds, tick it in the checklist below in the same commit.

## Progress checklist

- [x] **MS0 Tooling and skeleton**: [x] T0.1 [x] T0.2 [x] T0.3
- [x] **MS1 Errors**: [x] T1.1
- [x] **MS2 IP classification**: [x] T2.1 [x] T2.2 [x] T2.3
- [x] **MS3 Hosts and policy**: [x] T3.1 [x] T3.2
- [x] **MS4 Deadline and resolution**: [x] T4.1 [x] T4.2
- [x] **MS5 Network backend**: [x] T5.1 [x] T5.2 [x] T5.3
- [x] **MS6 Transport**: [x] T6.1 [x] T6.2 [x] T6.3 [x] T6.4
- [x] **MS7 Clients**: [x] T7.1
- [x] **MS8 End-to-end security suites**: [x] T8.1 [x] T8.2 [x] T8.3 [x] T8.4 [x] T8.5
- [x] **MS9 Docs and examples**: [x] T9.1 [x] T9.2
- [x] **MS10 CI**: [x] T10.1
- [x] **MS11 Release build (no publishing)**: [x] T11.1

There are 12 milestones and 28 tasks.

## Prototype regression tests (must exist, by these names or the mapped name)

The prototype review left 8 failing tests. Their intent is reproduced here:

| Prototype test | Finding | New test (task) |
|---|---|---|
| `test_blocked_hosts_match_regardless_of_idna_spelling[xn--bcher-kva.example-http://bücher.example/]` | M1 | `test_policy.py::test_blocked_hosts_match_regardless_of_idna_spelling[punycode-pattern-unicode-url]` (T3.2) |
| `test_blocked_hosts_match_regardless_of_idna_spelling[*.bücher.example-http://www.bücher.example/]` | M1 | `test_policy.py::test_blocked_hosts_match_regardless_of_idna_spelling[unicode-wildcard-mixed-url]` (T3.2) |
| `test_embedded_ipv4_is_classified_even_when_prefix_allowed[64:ff9b::a9fe:a9fe]` | M2 | `test_ip.py::test_embedded_ipv4_is_classified_even_when_prefix_allowed[nat64-metadata]` (T2.2) |
| `test_embedded_ipv4_is_classified_even_when_prefix_allowed[64:ff9b::7f00:1]` | M2 | `...[nat64-loopback]` (T2.2) |
| `test_embedded_ipv4_is_classified_even_when_prefix_allowed[2002:a9fe:a9fe::]` | M2 | `...[6to4-metadata]` (T2.2) |
| `test_total_timeout_bounds_header_phase` | M3 | `test_timeouts_e2e.py::test_total_timeout_bounds_header_phase[sync\|asyncio\|trio]` (T8.4) |
| `test_total_timeout_spans_redirect_chain` | M3 | `test_timeouts_e2e.py::test_total_timeout_spans_redirect_chain[...]` (T8.4) |
| `test_head_with_large_content_length_is_not_too_large` | m1 | `test_transport.py::test_no_body_responses_ignore_content_length[HEAD]` (T6.2) and `test_timeouts_e2e.py::test_head_with_large_content_length_is_not_too_large` (T8.4, real server) |

---

## MS0 — Tooling and skeleton

### T0.1 Project configuration

**Files:** `pyproject.toml`, `uv.lock` (generated), `CHANGELOG.md` (with an "Unreleased" section)

**Contents of `pyproject.toml`:**
- `[build-system]` uses hatchling. `[project]`: `name = "pinhttpx"`, `version = "0.1.0.dev0"`,
  `requires-python = ">=3.11"`, `license = "MIT"`, `license-files = ["LICENSE"]`, the readme, a
  description, keywords, classifiers (Alpha, Typed, Security), and `authors = [{ name = "Allen Nadar" }]`
  with no email.
- `dependencies = ["httpx>=0.28,<1", "httpcore>=1.0.5,<2", "anyio>=4", "idna>=3.7"]`.
- `[dependency-groups] dev = ["pytest>=8", "pytest-cov", "anyio[trio]>=4", "trustme", "ruff", "mypy", "fastapi", "build", "twine"]`.
- `[tool.hatch.build.targets.wheel] packages = ["src/pinhttpx"]`. The sdist must exclude `.github`, `docs/plans`
  and `tests/__pycache__`.
- `[tool.pytest.ini_options]`: `testpaths = ["tests"]`, `addopts = "-q --strict-markers"`,
  `filterwarnings = ["error"]` (warnings fail the suite).
- `[tool.ruff]`: `line-length = 100`, `src = ["src", "tests"]`, `extend-include = ["*.md"]` only if the ruff
  version formats Markdown code blocks; otherwise leave Markdown out and say so in a comment. Lint
  `select = ["E","F","I","UP","B","S","SIM","RUF","PT"]`; per-file ignore `S` for `tests/*` and `examples/*`.
- `[tool.mypy]`: `strict = true`, `files = ["src", "tests", "examples"]`.
- `[tool.coverage.run]`: `source = ["pinhttpx"]`, `branch = true`. `[tool.coverage.report]`:
  `show_missing = true`, `exclude_also = ["if TYPE_CHECKING:", "@overload"]`.

**Tests:** none. The acceptance command running green on an empty test suite is the check, so add the
trivial `tests/test_public_api.py::test_package_imports` from T0.2 in the same PR.

**Edge cases:** `uv sync` must work on 3.11. Do not pin a ruff version that cannot parse 3.11 targets.

**Done when:** `uv sync` succeeds, and the acceptance command passes once T0.2 lands.

### T0.2 Package skeleton and public-API guard

**Files:** `src/pinhttpx/__init__.py`, `src/pinhttpx/py.typed` (empty), `tests/__init__.py` (empty),
`tests/test_public_api.py`

**Behaviour:** `__init__` exposes `__version__ = importlib.metadata.version("pinhttpx")` and
`__all__: list[str]`. It grows as modules land; at this point it holds only `__version__`.

**Tests (`test_public_api.py`):**
- `test_package_imports`: `import pinhttpx` works, and `pinhttpx.__version__` is a non-empty str.
- `test_version_matches_metadata`: `__version__ == importlib.metadata.version("pinhttpx")`.
- `test_py_typed_present`: `importlib.resources.files("pinhttpx") / "py.typed"` exists.
- `test_no_private_httpx_imports` (NFR-06): parse every `src/pinhttpx/*.py` with `ast`. No `Import` or
  `ImportFrom` names a module that matches `^(httpx|httpcore)\._`, and no attribute access chain such as
  `httpx._...` or `httpcore._...` appears.
- `test_declared_dependencies_cover_imports` (m4): collect the top-level third-party imports in
  `src/pinhttpx` with `ast`, ignoring the stdlib through `sys.stdlib_module_names`. Each one appears in
  `importlib.metadata.requires("pinhttpx")`.
- `test_all_is_sorted_and_exported` (filled in at T8.5): every name in `__all__` is an attribute of the
  package.

**Done when:** the acceptance command passes.

### T0.3 Test harness: servers, fakes, mode fixture

**Files:** `tests/conftest.py`, `tests/_servers.py`, `tests/_fakes.py`, `tests/test_harness.py`

**`tests/_servers.py`:**
- `class ScriptedHandler(BaseHTTPRequestHandler)` with HTTP/1.1 routes:
  - `/ok`: 200 `ok`
  - `/redirect?to=<url>&code=<n>&d=<sec>`
  - `/big?n=<bytes>`: honest Content-Length
  - `/stream?n=<bytes>`: close-delimited, no Content-Length
  - `/drip?n=<chunks>&every=<sec>`: body drip
  - `/slowhdr?lines=<n>&every=<sec>`: header drip written raw
  - `/gzip`
  - `/encoding?value=<v>`
  - `/status?code=<n>&cl=<n>`
  - `/host`: echoes `Host` and SNI
  - `HEAD` on any path returns `Content-Length: 999999999` with no body
- `@contextmanager def http_server() -> Iterator[ServerInfo]`: a threaded server on `127.0.0.1:0`.
  `ServerInfo` is a dataclass with `port`, `url(path)` and `requests` (a list of the paths seen).
- `@contextmanager def tls_server(ca: trustme.CA, hostname: str) -> Iterator[ServerInfo]`: the same server
  wrapped in TLS. It records the SNI through `sni_callback` into `ServerInfo.last_sni`.
- `@contextmanager def blackhole_listener() -> Iterator[int]`: a listening socket with backlog 0 that
  never accepts. It is used to simulate slow connects; where that is not reliable on the platform, use the
  `SlowConnectBackend` fake instead.

**`tests/_fakes.py`:**
- `class RecordingBackend(httpcore.NetworkBackend)` and `AsyncRecordingBackend`: they record
  `(host, port, timeout)` for every `connect_tcp` call in `.dials`, then delegate to `SyncBackend` /
  `AnyIOBackend`. They expose a `dials: list[tuple[str, int, float | None]]` attribute.
- `class ScriptedBackend` and `AsyncScriptedBackend`: in-memory streams that answer with canned raw HTTP
  bytes keyed by `(ip, port)`. They are used for redirect tests under the **default** policy, where public
  IPs are faked and no real network is touched. They record dials the same way.
- `class SlowConnectBackend` and async: `connect_tcp` sleeps `delay` seconds (respecting `timeout`, and
  raising `httpcore.ConnectTimeout` when it is exceeded), then raises `httpcore.ConnectError`.
- `def fake_resolver(table: dict[str, list[str]]) -> Resolver` and an async twin. They count calls per host
  in `.calls: Counter[str]`, and an unknown host raises `httpcore.ConnectError`.
- `class FlipResolver`: returns `first` on call 1 and `second` on later calls, for rebinding. Sync and async.
- `class SlowResolver`: sleeps `delay` and then returns.

**`tests/conftest.py`:**
- `@pytest.fixture(params=["sync", "asyncio", "trio"]) def mode(request) -> str`
- `def run(mode, policy, method, url, *, resolver_table=None, inner=None, **client_kwargs) -> httpx.Response`:
  builds a `SafeClient` or `SafeAsyncClient`, runs the request, reads the body, and returns the response.
  It re-raises exceptions unchanged. Async modes run through `anyio.run(..., backend=mode)`. (Implement
  it once T7.1 exists. Until then T0.3 provides only the servers and fakes.)
- Fixtures: `http_srv` (module scope), `ca` (trustme CA, session scope), `loopback_policy(port)`. The last
  returns `Policy(allow_networks=["127.0.0.0/8"], allowed_ports={port})` for tests that need a real
  local server.

**Tests (`test_harness.py`):** these check the harness itself.
- `test_http_server_serves_ok`: plain `httpx.get(srv.url("/ok"))` returns 200 with body `ok`.
- `test_recording_backend_records_dials`: a direct `connect_tcp` to the local server is recorded once.
- `test_fake_resolver_counts_calls`: two calls are counted, and an unknown host raises `ConnectError`.
- `test_flip_resolver_flips`: the first call returns `first` and the second returns `second`.
- `test_scripted_backend_returns_canned_response`: `httpcore.ConnectionPool(network_backend=ScriptedBackend(...))`
  returns the canned status.

**Done when:** the acceptance command passes and the harness tests are green.

---

## MS1 — Errors

### T1.1 Exception hierarchy

**Files:** `src/pinhttpx/_errors.py`, `tests/test_errors.py`. Export everything from `__init__`.

**Signatures:** see ARCHITECTURE section 7. Each subclass keeps httpx's constructor convention
`(message: str, *, request: httpx.Request | None = None)` and adds keyword-only attributes:
- `BlockedSchemeError(message, *, scheme, request=None)`
- `BlockedPortError(message, *, port, request=None)`
- `BlockedHostError(message, *, host, reason, request=None)`
- `BlockedAddressError(host: str, address: str, reason: str, *, request=None)`. The message is built as
  `f"{host!r} resolves to {address}, which is blocked ({reason})"`.
- `BlockedRequestError(message, *, request=None)`
- `ResponseTooLargeError(message, *, limit: int, received: int | None, request=None)`
- `UnsupportedContentEncodingError(message, *, encoding: str, request=None)`
- `class TotalTimeoutError(SSRFError, httpx.TimeoutException)` with `(message, *, timeout: float | None, request=None)`

**Tests (`test_errors.py`):**
- `test_all_errors_subclass_ssrf_error[<cls>]`: `issubclass(cls, SSRFError)` and
  `issubclass(cls, httpx.TransportError)`.
- `test_ssrf_error_is_httpx_http_error`: `except httpx.HTTPError` catches an `SSRFError`.
- `test_total_timeout_is_httpx_timeout`: `issubclass(TotalTimeoutError, httpx.TimeoutException)`, and the MRO
  puts `SSRFError` before `httpx.TimeoutException`.
- `test_blocked_address_error_attributes`: `.host`, `.address` and `.reason` are set, and `str()` contains
  all three.
- `test_error_attributes_roundtrip[<cls>]`: each keyword attribute is stored.
- `test_request_attribute_settable`: an error built with `request=req` has `.request is req`. Built without
  it, accessing `.request` raises `RuntimeError`, which is httpx behaviour.
- `test_error_pickle_roundtrip[<cls>]` (review addendum): pickle, `copy.copy` and `copy.deepcopy` preserve type, `str()`, keyword attributes and `.request`.

**Edge cases:** `httpx.RequestError.request` raises if unset. Do not override that behaviour.

**Done when:** the acceptance command passes.

---

## MS2 — IP classification (`_ip.py`, pure)

### T2.1 Range tables, metadata networks, `ip_block_reason`, `is_public_ip`

**Files:** `src/pinhttpx/_ip.py`, `tests/test_ip.py`. Export `ip_block_reason` and `is_public_ip`.

**Signatures:**
```python
IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network
BLOCKED_TABLE: tuple[tuple[IPNetwork, str], ...]      # ARCHITECTURE §4.2 + prototype table
METADATA_NETWORKS: tuple[IPNetwork, ...]              # ARCHITECTURE §4.2
def unwrap_mapped(ip: IPAddress) -> IPAddress: ...    # ::ffff:a.b.c.d -> a.b.c.d
def coerce_ip(ip: str | IPAddress) -> IPAddress: ...  # strips "%zone", raises ValueError
def ip_block_reason(ip, *, allow_networks=(), block_networks=()) -> str | None: ...
def is_public_ip(ip: str | IPAddress) -> bool: ...
```

**Behaviour:** this is the precedence in ARCHITECTURE section 4.2, steps 1–8. Step 4 (embedded addresses)
is wired in T2.2. Leave a call to `embedded_ipv4` that returns `()` until then.

The table holds:
- IPv4: `0.0.0.0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.0.2/24`,
  `192.88.99/24`, `192.168/16`, `198.18/15`, `198.51.100/24`, `203.0.113/24`, `224/4`, `240/4`
- IPv6: `::1/128`, `::/128`, `::/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`,
  `100:0:0:1::/64`, `2001::/32`, `2001:2::/48`, `2001:10::/28`, `2001:20::/28`, `2001:db8::/32`,
  `2002::/16`, `3fff::/20`, `5f00::/16`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`

Version mismatch: an IPv4 address is never "in" an IPv6 network. Compare `version` before testing
membership.

**Tests (`test_ip.py`):**
- `test_blocked_ipv4[<id>]` asserts a non-None reason containing the expected keyword. Cases:
  `0.0.0.0`, `10.0.0.1`, `100.64.0.1`, `100.127.255.255`, `127.0.0.1`, `127.255.255.254`, `169.254.1.1`,
  `172.16.0.1`, `172.31.255.255`, `192.0.0.8`, `192.0.2.1`, `192.88.99.1`, `192.168.0.1`, `198.18.0.1`,
  `198.19.255.255`, `198.51.100.1`, `203.0.113.1`, `224.0.0.1`, `239.255.255.255`, `240.0.0.1`,
  `255.255.255.255`.
- `test_blocked_ipv6[<id>]`: `::1`, `::`, `fe80::1`, `fe80::1%eth0` (zone stripped), `fc00::1`,
  `fd12:3456::1`, `ff02::1`, `100::1`, `2001:2::1` (`benchmarking-2001-2`), `2001:db8::1`, `2001:10::1`,
  `2001:20::1`, `3fff::1`, `5f00::1`, `fec0::1`, `64:ff9b::808:808`, `2002:808:808::`, `2001:0:808:808::1`.
- `test_public_addresses_allowed[<id>]` returns `None` for `8.8.8.8`, `1.1.1.1`, `93.184.216.34`,
  `2606:4700:4700::1111`, `2001:4860:4860::8888`.
- `test_ipv4_mapped_classified_by_embedded[<id>]`: `::ffff:127.0.0.1`, `::ffff:7f00:1`,
  `0:0:0:0:0:ffff:127.0.0.1` and `::ffff:10.0.0.1` are blocked. `::ffff:8.8.8.8` is allowed.
- `test_metadata_always_blocked[<id>]`: `169.254.169.254`, `169.254.0.23`, `169.254.169.123`,
  `169.254.169.253`, `169.254.170.2`, `168.63.129.16`, `100.100.100.200`, `192.0.0.192`, `fd00:ec2::254`,
  `fd00:ec2::23`, `fd20:ce::254`, `fd00:c1::a9fe:a9fe`, `::ffff:169.254.169.254`. The reason is
  `"cloud metadata endpoint"`.
- `test_metadata_network_cannot_be_unlocked[<id>]` (M2): with `allow_networks=[169.254.0.0/16]`,
  `169.254.0.23`, `169.254.169.123` and `169.254.169.254` are still blocked. With
  `allow_networks=[fd00::/8]`, `fd00:ec2::254` is still blocked. With `[168.63.129.16/32]`, that address is
  still blocked.
- `test_allow_networks_exempts_private`: `10.1.2.3` is allowed with `allow_networks=[10.0.0.0/8]`.
- `test_block_networks_wins_over_allow`: `10.1.2.3` with both allow `10/8` and block `10.1.0.0/16` is blocked,
  with a reason containing `blocked network`.
- `test_block_networks_blocks_public`: `93.184.216.34` with block `93.184.216.0/24` is blocked.
- `test_version_mismatch_never_matches`: an IPv4 address with only IPv6 `allow_networks` is still blocked,
  and the call does not crash.
- `test_is_global_fallback_fails_closed`: monkeypatch the table to be empty. `10.0.0.1` is still blocked with
  `"not globally routable"`.
- `test_invalid_ip_raises_value_error[<id>]`: `"example.com"`, `""` and `"1.2.3"` passed as a str raise.
- `test_is_public_ip_matches_reason`: for every case above, `is_public_ip(x) == (ip_block_reason(x) is None)`.

**Edge cases:** `ipaddress` behaviour differs between Python versions, which is why the table is explicit.
Tests must pass on 3.11 to 3.15 unchanged. A zone ID on an IPv4 string is invalid.

**Done when:** the acceptance command passes, and the 3.11 and 3.12 local runs agree.

### T2.2 Embedded IPv4 in transition addresses (fixes M2)

**Files:** `_ip.py` (add), `tests/test_ip.py` (add)

**Signature:** `def embedded_ipv4(ip: IPv6Address) -> tuple[IPv4Address, ...]`, following the table in
ARCHITECTURE section 4.3. Wire it into `ip_block_reason` step 4. Recursion is by classifying each IPv4
through steps 2 to 7 with the same allow and block lists. The reason format is `"embeds <v4>: <inner reason>"`.

**Tests:**
- `test_embedded_ipv4_extraction[<id>]`, exact tuples:

  | id | input | expected |
  |---|---|---|
  | nat64 | `64:ff9b::7f00:1` | `(127.0.0.1,)` |
  | nat64-local | `64:ff9b:1:7f00:0:100::` | contains `127.0.0.1` (RFC 6052 /48 reading) |
  | nat64-local-56 | `64:ff9b:1:80a:0:1:0:0` | contains `10.0.0.1` (RFC 6052 /56 reading) |
  | nat64-local-64 | `64:ff9b:1:808:a:0:100:0` | contains `10.0.0.1` (RFC 6052 /64 reading) |
  | nat64-local-low | `64:ff9b:1::a9fe:a9fe` | contains `169.254.169.254` |
  | 6to4 | `2002:a9fe:a9fe::1` | `(169.254.169.254,)` |
  | teredo | `2001:0:808:808:0:0:80ff:fffe` | `(8.8.8.8, 127.0.0.1)` |
  | compat | `::7f00:1` | `(127.0.0.1,)` |
  | siit | `::ffff:0:7f00:1` | `(127.0.0.1,)` |
  | plain | `2606:4700::1` | `()` |

- `test_embedded_ipv4_is_classified_even_when_prefix_allowed[<id>]` (prototype regression, M2). Use
  `allow_networks=[64:ff9b::/96, 64:ff9b:1::/48, 2002::/16, 2001::/32]`. Each case is blocked and the reason
  starts with `embeds`:
  - `nat64-metadata`: `64:ff9b::a9fe:a9fe`
  - `nat64-loopback`: `64:ff9b::7f00:1`
  - `nat64-rfc1918`: `64:ff9b::a00:1`
  - `nat64-local-loopback`: `64:ff9b:1:7f00:0:100::`
  - `nat64-local-56-rfc1918`: `64:ff9b:1:80a:0:1:0:0`
  - `nat64-local-64-rfc1918`: `64:ff9b:1:808:a:0:100:0`
  - `6to4-metadata`: `2002:a9fe:a9fe::`
  - `6to4-loopback`: `2002:7f00:1::`
  - `teredo-client-loopback`: `2001:0:808:808:0:0:80ff:fffe`
  - `teredo-server-loopback`: `2001:0:7f00:1::`
- `test_allowed_nat64_prefix_still_allows_public_embedded`: with `64:ff9b::/96` allowed,
  `64:ff9b::808:808` returns `None`.
- `test_embedded_private_allowed_only_if_inner_allowed`: with allow `[64:ff9b::/96, 10.0.0.0/8]`,
  `64:ff9b::a00:1` returns `None`. Without `10/8` it is blocked.
- `test_embedded_metadata_never_unlockable`: allow `[64:ff9b::/96, 169.254.0.0/16]`. `64:ff9b::a9fe:a9fe`
  is still blocked.
- `test_block_networks_applies_to_embedded`: allow `[64:ff9b::/96]` and block `[8.8.8.0/24]`.
  `64:ff9b::808:808` is blocked.

**Done when:** the acceptance command passes.

### T2.3 IP-literal parsing, including legacy IPv4 notations

**Files:** `_ip.py` (add), `tests/test_ip.py` (add)

**Signature:** `def parse_ip_literal(host: str) -> IPAddress | None`, as in ARCHITECTURE section 4.4.
Accept and strip `[...]` brackets and the `%zone`, and strip one trailing dot. A host is "numeric-looking"
when every dot-separated part matches `^(0x[0-9a-f]*|[0-9]+)$` (case-insensitive). Numeric-looking but
invalid hosts raise `ValueError`. Hosts that are not numeric-looking return `None`.

**Tests:**
- `test_parse_legacy_ipv4[<id>]`, value equality:

  | input | expected |
  |---|---|
  | `2130706433` | 127.0.0.1 |
  | `0x7f000001` | 127.0.0.1 |
  | `017700000001` | 127.0.0.1 |
  | `0x7f.1` | 127.0.0.1 |
  | `127.1` | 127.0.0.1 |
  | `127.0.1` | 127.0.0.1 |
  | `0x7f.0x0.0x0.0x1` | 127.0.0.1 |
  | `0177.0.0.1` | 127.0.0.1 |
  | `127.0.0.1.` | 127.0.0.1 |
  | `0251.0376.0251.0376` | 169.254.169.254 |
  | `2852039166` | 169.254.169.254 |
  | `0xa9fea9fe` | 169.254.169.254 |
  | `0` | 0.0.0.0 |
  | `8.8.8.8` | 8.8.8.8 |
- `test_parse_ipv6_literal[<id>]`: `[::1]`, `::1`, `[fe80::1%eth0]` → `fe80::1`, and `[::ffff:127.0.0.1]`.
- `test_parse_returns_none_for_names[<id>]`: `example.com`, `localhost`, `1.example`, `0x.example`, `xn--80ak6aa92e.com`.
- `test_parse_rejects_malformed_numeric[<id>]` raises `ValueError` for `4294967296`, `0x100000000`, `1.2.3.4.5`,
  `256.1.1.1`, `1.2.3.256`, `1..2.3`, `08.1.1.1` (invalid octal digit), `0x`, and `1.2.65536`.

**Edge cases:** `1.2.65536` overflows a 16-bit last part. Empty parts are rejected. Whether a lone `0x` is
treated as zero or rejected must be decided and documented. The plan chooses **reject**.

**Done when:** the acceptance command passes.

---

## MS3 — Hosts and policy

### T3.1 Host normalisation and matching (`_hosts.py`, fixes M1)

**Files:** `src/pinhttpx/_hosts.py`, `tests/test_hosts.py`

**Signatures:**
```python
METADATA_HOSTNAMES: frozenset[str]        # normalised; ARCHITECTURE §4.2
def normalize_host(host: str) -> str: ...  # strip, lower, one trailing dot, IDNA-encode non-ASCII labels
def normalize_pattern(pattern: str) -> str: ...  # same, keeps a leading "*."; ValueError on bad pattern
def host_matches(host: str, patterns: Iterable[str]) -> bool: ...  # inputs already normalised
```

Use `idna.encode(label, uts46=True)` label by label. Plain ASCII labels are only lower-cased. ASCII labels
that start with `xn--` are validated with `idna.encode` too, which rejects invalid punycode. A label that
fails IDNA raises `ValueError` in both functions. `Policy` lets the error propagate for a bad pattern, and
`Policy.host_denial` returns `"invalid IDNA host"` for a bad request host, which the transport raises as
`BlockedHostError`. This fails closed. Hosts are UTS #46 / NFKC mapped (including fullwidth digits and
ideographic dots) before `parse_ip_literal` is checked, so non-ASCII compatibility forms such as
`１２７.０.０.１` normalise to `127.0.0.1`, and all IP literals (`parse_ip_literal` is not `None`) are
canonicalised to `str(unwrap_mapped(ip))` (unwrapping IPv4-mapped IPv6 addresses to IPv4 and stripping
IPv6 brackets and zone IDs). Numeric-looking hosts that fail `parse_ip_literal` and `%` outside an IPv6
zone ID raise `ValueError`. `normalize_pattern` rejects wildcard patterns with IP-like (all-numeric)
suffixes.

Add the test `test_invalid_idna_host_raises`: `normalize_host("xn--a.example")`, an invalid punycode
label, raises `ValueError`.

**Tests (`test_hosts.py`):**
- `test_normalize_host_basic[<id>]`: `"Example.COM."` → `"example.com"`, `" example.com "` → `"example.com"`.
- `test_normalize_host_idna_equivalence[<id>]`: `bücher.example`, `BÜCHER.example.`,
  `xn--bcher-kva.example` and `XN--BCHER-KVA.EXAMPLE` all normalise to `xn--bcher-kva.example`. Also
  `www.bücher.example` → `www.xn--bcher-kva.example`.
- `test_normalize_host_uts46_mapping`: `ｅｘａｍｐｌｅ.com` (fullwidth) → `example.com`, and `straße.de` follows
  idna's UTS #46 output. Assert against `idna.encode` directly, so the test documents the behaviour.
- `test_normalize_pattern_wildcard[<id>]`: `*.bücher.example` → `*.xn--bcher-kva.example`, and `*.EXAMPLE.com.` → `*.example.com`.
- `test_normalize_pattern_rejects[<id>]` raises `ValueError` for `*`, `*.`, `a.*.b`, `**.a`, `""`, `a..b`, and `.a`.
- `test_pattern_matches_all_spellings[<id>]`: the pattern `*.bücher.example` matches
  `normalize_host("www.bücher.example")` and `normalize_host("www.xn--bcher-kva.example")`, but does not
  match `xn--bcher-kva.example`, the apex.
- `test_wildcard_matches_deep_subdomain`: `*.example.com` matches `a.b.example.com`.
- `test_wildcard_does_not_match_suffix_trick[<id>]`: `*.example.com` does not match `evilexample.com` or
  `example.com.evil.net`.
- `test_metadata_hostnames_normalised`: every entry equals `normalize_host(entry)`, and
  `normalize_host("METADATA.GOOGLE.INTERNAL.")` is in the set.
- `test_ip_literal_passthrough`: `normalize_host("127.0.0.1")` returns `"127.0.0.1"` and `normalize_host("[::1]")` returns `"::1"`.
- `test_normalize_host_canonicalises_ip_literals[<id>]` and `test_normalize_host_rejects_malformed_ip_and_percent[<id>]`: legacy IPv4, compressed/bracketed/zoned IPv6, IPv4-mapped unwrapping, malformed numeric literals, and `%` outside IPv6 zone IDs.
- `test_normalize_pattern_rejects_numeric_and_ip_wildcards[<id>]` and `test_normalize_pattern_ip_and_numeric_label[<id>]`: rejects IP-like wildcard suffixes and canonicalises exact IP patterns.

**Done when:** the acceptance command passes.

### T3.2 `Policy`

**Files:** `src/pinhttpx/_policy.py`, `tests/test_policy.py`. Export `Policy`.

**Signature and behaviour:** see ARCHITECTURE sections 3.1 and 4.1. `address_denial(ip)` delegates to
`ip_block_reason` with the policy's networks. `effective_port("http", None) == 80`,
`effective_port("https", None) == 443`, and any other scheme with `None` returns `0` (which is never
allowed).

**Tests (`test_policy.py`):**
- `test_defaults`: every default value from ARCHITECTURE section 3.1.
- `test_frozen`: assigning an attribute raises `dataclasses.FrozenInstanceError`.
- `test_hashable_and_equal`: two policies with the same arguments are equal and have equal hashes.
- `test_iterables_are_normalised`: a list given for ports becomes a `frozenset`, schemes are lower-cased, and
  CIDR strings become network objects (`strict=False`, so `10.0.0.1/8` is accepted as `10.0.0.0/8`).
- `test_invalid_values_rejected[<id>]` raises `ValueError` for: empty schemes, port `0`, port `65536`,
  `max_response_bytes=0`, `max_redirects=-1`, `total_timeout=0`, `total_timeout=-1`, `total_timeout=10**400`,
  invalid scheme syntax (`"http:"`, `"ht tp"`), the CIDR `"nope"`, the pattern `"*"`, and `max_redirects=True` (a bool).
- `test_host_denial_metadata[<id>]`: `metadata.google.internal`, `METADATA.GOOGLE.INTERNAL.` and
  `metadata.goog` each give `"cloud metadata hostname"`.
- `test_blocked_hosts_match_regardless_of_idna_spelling[<id>]` (prototype regression, M1). Pass the request
  host as `httpx.URL(url).raw_host.decode()`. Each case is denied:
  - `punycode-pattern-unicode-url`: pattern `xn--bcher-kva.example`, URL `http://bücher.example/`
  - `unicode-wildcard-mixed-url`: pattern `*.bücher.example`, URL `http://www.bücher.example/`
  - `unicode-pattern-punycode-url`: pattern `bücher.example`, URL `http://xn--bcher-kva.example/`
  - `upper-trailing-dot`: pattern `bücher.example`, URL `http://BÜCHER.EXAMPLE./`
- `test_allowed_hosts_unicode_pattern_allows_punycode_request`: `allowed_hosts=["*.bücher.example"]`, and
  the request host from `http://www.bücher.example/` gives `None`.
- `test_allowed_hosts_denies_others`: `allowed_hosts=["example.com"]`, and `other.com` gives
  `"host is not in allowed_hosts"`.
- `test_blocked_wins_over_allowed`: the same host in both lists is denied with the blocked reason.
- `test_empty_host_denied`: `""` gives `"empty host"`.
- `test_address_denial_delegates`: `Policy(allow_networks=["10.0.0.0/8"]).address_denial("10.0.0.1") is None`.
- `test_effective_port[<id>]`.
- `test_fullwidth_digit_host_is_treated_as_ip[<id>]` (MS2 review S4): fullwidth-digit / ideographic-dot hosts are UTS #46 mapped before `parse_ip_literal`, treated as `127.0.0.1`, and denied.
- `test_blocked_hosts_ip_literal_matches_all_spellings[<id>]`, `test_blocked_hosts_bracketed_and_zoned_ipv6_matches[<id>]`, `test_allowed_hosts_ip_literal_matches_all_spellings`, and `test_host_denial_rejects_percent_and_malformed_numeric[<id>]` (MS3 review M1, m2).

**Done when:** the acceptance command passes.

---

## MS4 — Deadline and resolution

### T4.1 `Deadline` and its context variable (`_deadline.py`)

**Files:** `src/pinhttpx/_deadline.py`, `tests/test_deadline.py`

**Signatures:** see ARCHITECTURE section 5. Also add
`def resolve_deadline(policy: Policy, extensions: dict[str, Any]) -> Deadline`. It returns
`current_deadline()`, otherwise `extensions[DEADLINE_EXTENSION]`, otherwise a new deadline that it stores in
`extensions`. `Deadline.check()` raises
`TotalTimeoutError(f"total_timeout of {timeout}s exceeded", timeout=...)`.

**Tests (`test_deadline.py`):** use a monkeypatched `time.monotonic` (a fake clock fixture), with no real
sleeping.
- `test_unbounded`: `Deadline.start(None)` gives `remaining()` of `None`, `expired()` of `False`, and
  `clamp(5.0) == 5.0`.
- `test_remaining_counts_down`: start(10) and advance the clock 3, giving `remaining() == 7`.
- `test_remaining_never_negative`: advance 20, giving `remaining() == 0` and `expired()` true.
- `test_clamp[<id>]`: `clamp(None)` is the remaining time, `clamp(2)` with 7 remaining is 2, and `clamp(9)`
  with 7 remaining is 7.
- `test_check_raises_total_timeout`: after expiry, `check()` raises `TotalTimeoutError` with `.timeout == 10`.
- `test_use_deadline_sets_and_resets`: inside the block `current_deadline() is d`, and afterwards it is
  `None`. Nested blocks restore the outer deadline.
- `test_use_deadline_isolated_between_threads`: a deadline set in the main thread is not visible in a new
  thread.
- `test_use_deadline_isolated_between_tasks` (anyio, asyncio and trio): two concurrent tasks see their own
  deadlines.
- `test_resolve_deadline_prefers_context`: the contextvar deadline wins over the extension.
- `test_resolve_deadline_uses_extension`, and
  `test_resolve_deadline_creates_and_stores`: with neither present, the extension is set to the new object.

**Done when:** the acceptance command passes.

### T4.2 Resolvers with a bounded wait (`_resolve.py`)

**Files:** `src/pinhttpx/_resolve.py`, `tests/test_resolve.py`. Export `Resolver` and `AsyncResolver`.

**Signatures:**
```python
Resolver = Callable[[str, int], Sequence[str]]
AsyncResolver = Callable[[str, int], Awaitable[Sequence[str]]]
def system_resolver(host: str, port: int) -> Sequence[str]: ...           # getaddrinfo SOCK_STREAM
async def system_async_resolver(host: str, port: int) -> Sequence[str]: ...  # anyio.getaddrinfo
def resolve_bounded(resolver: Resolver, host: str, port: int, timeout: float | None) -> Sequence[str]: ...
async def resolve_bounded_async(resolver: AsyncResolver, host: str, port: int,
                                timeout: float | None) -> Sequence[str]: ...
```

**Behaviour:**
- `resolve_bounded` submits to a module-level `ThreadPoolExecutor(max_workers=8, thread_name_prefix="pinhttpx-dns")`,
  waits for `timeout`, and on expiry raises `httpcore.ConnectTimeout("DNS resolution timed out for ...")`.
  A `socket.gaierror` becomes `httpcore.ConnectError`.
- When `timeout is None`, it calls inline with no thread.
- The async version uses `anyio.fail_after(timeout)` and does the same mapping.

**Tests (`test_resolve.py`):**
- `test_system_resolver_localhost`: `system_resolver("localhost", 80)` contains `127.0.0.1` or `::1`.
- `test_resolve_bounded_returns_result`: a fake resolver's result is passed through.
- `test_resolve_bounded_times_out`: `SlowResolver(delay=2)` with `timeout=0.2` raises `httpcore.ConnectTimeout`
  in under 0.5 s.
- `test_resolve_bounded_maps_gaierror`: a resolver raising `socket.gaierror` gives `httpcore.ConnectError`.
- `test_resolve_bounded_async_times_out[asyncio|trio]`: the same as the sync test.
- `test_resolve_bounded_none_timeout_inline`: with `timeout=None`, no thread is used. Assert that the call
  ran in the calling thread, using `threading.get_ident`.

**Done when:** the acceptance command passes.

---

## MS5 — Network backend

### T5.1 `validate_addresses`

**Files:** `src/pinhttpx/_backend.py`, `tests/test_backend.py`

**Signature:**
`def validate_addresses(host: str, addresses: Iterable[str | IPAddress], policy: Policy) -> list[str]`

**Behaviour:** classify **every** address and raise `BlockedAddressError` on the first bad one, so the whole
set is rejected. An unparseable entry raises `BlockedAddressError(reason="unparseable address")`. The result
is de-duplicated with order preserved. An empty input raises `httpcore.ConnectError("no addresses ...")`.
IPv4-mapped answers are returned unwrapped to IPv4 text, because that is what gets dialled.

**Tests:**
- `test_validate_all_public_ok`: `["93.184.216.34", "2606:2800:220:1::"]` returns both.
- `test_validate_rejects_mixed_answer`: `["93.184.216.34", "10.0.0.1"]` raises, with `.address == "10.0.0.1"`.
- `test_validate_rejects_mapped_private`: `["::ffff:127.0.0.1"]` raises.
- `test_validate_dedupes_preserving_order`.
- `test_validate_unparseable`: `["not-an-ip"]` gives `BlockedAddressError` with reason `unparseable address`.
- `test_validate_empty_is_connect_error`.
- `test_validate_unwraps_mapped_public`: `["::ffff:8.8.8.8"]` returns `["8.8.8.8"]`.

### T5.2 `DeadlineStream` and `AsyncDeadlineStream`

**Files:** `_backend.py` (add), `tests/test_backend.py` (add)

**Signatures:**
```python
class DeadlineStream(httpcore.NetworkStream):
    def __init__(self, inner: httpcore.NetworkStream) -> None: ...
    def read(self, max_bytes: int, timeout: float | None = None) -> bytes: ...
    def write(self, buffer: bytes, timeout: float | None = None) -> None: ...
    def close(self) -> None: ...
    def start_tls(self, ssl_context, server_hostname=None, timeout=None) -> httpcore.NetworkStream: ...
    def get_extra_info(self, info: str) -> Any: ...
class AsyncDeadlineStream(httpcore.AsyncNetworkStream): ...   # async twins
```

**Behaviour:** on each `read`, `write` and `start_tls`, get `d = current_deadline()`. If `d` is set, call
`d.check()` and pass `d.clamp(timeout)` to the inner call. `start_tls` wraps the returned stream in a new
`DeadlineStream`. `get_extra_info` and `close` pass straight through.

**Tests** use a fake inner stream that records the timeouts it receives, and the fake clock:
- `test_read_clamps_timeout_to_deadline`: with a deadline 1 s away, `read(…, timeout=10)` passes `1`.
- `test_read_without_deadline_passes_timeout_unchanged`.
- `test_read_after_expiry_raises_total_timeout`: the inner stream is not called.
- `test_write_clamps_timeout`.
- `test_start_tls_returns_wrapped_stream`: `isinstance(result, DeadlineStream)`, and a read on the result
  is clamped.
- `test_get_extra_info_passthrough`.
- `test_async_stream_clamps[asyncio|trio]`.

### T5.3 `SafeNetworkBackend` and `SafeAsyncNetworkBackend`

**Files:** `_backend.py` (add), `tests/test_backend.py` (add). Export both backends.

**Behaviour of `connect_tcp(host, port, timeout, local_address, socket_options)`:**
1. `d = current_deadline()`. If `d` is set, call `d.check()`.
2. Normalise first via `normalize_host(host)` (so UTS #46 / NFKC compatibility forms such as fullwidth
   digits are mapped before IP detection), then `literal = parse_ip_literal(normalized)`. A `ValueError`
   becomes `BlockedHostError` with reason `"malformed numeric host"` for numeric-looking inputs and
   `"invalid host"` for non-numeric failures (empty normalised host gives `"empty host"`).
3. If there is no literal, `answers = resolve_bounded(self._resolver, normalized, port,
   d.clamp(timeout) if d else timeout)`.
4. `targets = validate_addresses(host, literal or answers, policy)`.
5. For each target: call `d.check()`, then try
   `inner.connect_tcp(ip, port, d.clamp(timeout) if d else timeout, local_address, socket_options)`. On
   `ConnectError` or `ConnectTimeout`, remember the error and continue.
6. Return `DeadlineStream(stream)`. If every attempt failed, re-raise the last error.

`connect_unix_socket` raises `BlockedRequestError("unix sockets are not permitted")`. `sleep` delegates.
Async is the same, using `resolve_bounded_async`.

**Tests (all on sync and async through a small local fixture):**
- `test_literal_never_resolves`: `connect_tcp("127.0.0.1", ...)` with allow `127/8` and a recording
  resolver makes 0 resolver calls and 1 dial to `127.0.0.1`.
- `test_legacy_literal_dials_parsed_value`: host `2130706433` with allow `127/8` dials `"127.0.0.1"`.
- `test_name_resolved_once_and_dialled_by_ip`: the resolver maps `pub.test` to `[127.0.0.1]` (allowed), so
  the resolver is called once, and the dial goes to `127.0.0.1`, never to `pub.test`.
- `test_private_answer_blocked_before_dial`: default policy, `evil.test` → `[10.0.0.1]`, gives
  `BlockedAddressError` and `dials == []`.
- `test_split_answer_blocked`: `[93.184.216.34, 127.0.0.1]` gives `BlockedAddressError` and `dials == []`.
- `test_malformed_numeric_host_blocked`: host `4294967296` gives `BlockedHostError`.
- `test_falls_through_to_next_address`: the inner backend fails on the first IP and succeeds on the second.
  Two dials happen, and the stream is returned.
- `test_all_addresses_fail_reraises_last`.
- `test_returns_deadline_stream`.
- `test_unix_socket_refused` (FR-21).
- `test_backend_receives_origin_hostname` (ADR 0001 compatibility guard): build
  `httpcore.ConnectionPool(network_backend=SafeNetworkBackend(..., inner=RecordingBackend))`, request
  `http://pub.test:<port>/ok` with the resolver mapping `pub.test` to `127.0.0.1`, and assert that the
  resolver saw `pub.test`. If httpcore ever stops passing the hostname, this test fails.
- `test_deadline_checked_before_each_attempt`: with the fake clock expiring after the first failed attempt,
  `TotalTimeoutError` is raised and only 1 dial happens.
- `test_connect_timeout_clamped_to_deadline`: the recording inner backend sees a `timeout` ≤ remaining.

**Done when (MS5):** the acceptance command passes.

---

## MS6 — Transport

### T6.1 Request checks and the sync transport skeleton

**Files:** `src/pinhttpx/_transport.py`, `tests/test_transport.py`. Export `SafeTransport`.

**Behaviour:** see ARCHITECTURE sections 3.4 and 4.1. `handle_request`:
1. `deadline = resolve_deadline(policy, request.extensions)`.
2. `_check_request(policy, request)`, which raises the right `SSRFError` with `.request` set.
3. `deadline.check()`.
4. Build the httpcore request from `raw_scheme`, `raw_host`, `port`, `raw_path`, headers and stream. Copy the
   extensions, and set `extensions["timeout"]` with every value clamped to the deadline.
5. Run `with use_deadline(deadline): resp = pool.handle_request(core_req)`.
6. Hand off to the response checks (T6.2).

The pool is `httpcore.ConnectionPool(ssl_context=..., max_connections, max_keepalive_connections,
keepalive_expiry, http1=True, http2=False, retries=0, network_backend=SafeNetworkBackend(...))`. `verify` is
`ssl.SSLContext | bool`; a bool goes through `httpx.create_ssl_context(verify=..., trust_env=False)`.

**Tests** use the `ScriptedBackend` or the local server, as noted:
- `test_scheme_blocked[file|gopher|ftp|dict|ws]`: `BlockedSchemeError`, `.request` set, `dials == []`.
- `test_port_blocked[22|6379|8080]`: `BlockedPortError`, `dials == []`.
- `test_port_any_when_none`: with `allowed_ports=None`, port 8080 on an allowed host reaches the dial.
- `test_host_blocked_uses_raw_host`: with blocked `*.bücher.example`, the URL `http://www.bücher.example/`
  gives `BlockedHostError`.
- `test_unsafe_extensions_refused[sni_hostname|target]` (m7): `BlockedRequestError` and `dials == []`.
- `test_unsafe_extensions_allowed_when_opted_in`: with `allow_unsafe_extensions=True`, the request goes
  through.
- `test_timeout_extension_clamped`: with `total_timeout=2` and a client timeout of 10, the httpcore request
  extensions seen by a spy pool have every timeout ≤ 2.
- `test_errors_carry_request[<each error>]`.

### T6.2 Response checks and the body budget

**Files:** `_transport.py` (add), `tests/test_transport.py` (add)

**Behaviour:** see ARCHITECTURE section 6. `_SyncBody(httpx.SyncByteStream)` iterates
`resp.iter_stream()`. For each chunk it enters `use_deadline(deadline)` around the inner `next()`, adds up
the bytes, and checks the cap and `deadline.check()`. On any exception it closes `resp`. `close()` calls
`resp.close()`. The returned `httpx.Response` carries `resp.extensions`.

**Tests** use the local server and `loopback_policy`:
- `test_content_length_over_cap_rejected`: `/big?n=100000` with a cap of 1000 gives `ResponseTooLargeError`,
  with `.limit == 1000` and `.received is None`.
- `test_streamed_over_cap_rejected`: `/stream?n=100000` with a cap of 1000 gives `ResponseTooLargeError`, and
  `.received` > 1000.
- `test_exactly_at_cap_allowed`: `/big?n=1000` with a cap of 1000 returns 200.
- `test_no_cap_when_none`.
- `test_no_body_responses_ignore_content_length[HEAD|204|304]` (m1, prototype regression): `HEAD` with
  `Content-Length: 999999999`, `/status?code=204&cl=999999999` and `/status?code=304&cl=999999999` each
  succeed under a cap of 1000.
- `test_compressed_rejected[gzip|GZIP|' gzip '|x-gzip|deflate|br|zstd|'identity, gzip'|'gzip;q=1']`:
  `UnsupportedContentEncodingError`.
- `test_identity_encoding_allowed[identity|'']`.
- `test_compression_allowed_when_disabled`: with `reject_content_encoding=False`, `/gzip` returns 200.
- `test_pool_reusable_after_abort`: with `max_connections=1`, after 3 size aborts a 4th request returns 200.
- `test_streaming_iter_raw_hits_cap`: `client.stream(...)` with `iter_raw()` raises at the cap.

### T6.3 Exception mapping and deadline mapping

**Files:** `_transport.py` (add), `tests/test_transport.py` (add)

**Behaviour:** an explicit table maps httpcore exceptions to httpx ones, most specific first. `SSRFError`
passes through. Any timeout-type exception (httpcore `TimeoutException`, `TimeoutError`, or anyio's
deadline cancellation) **while `deadline.expired()`** becomes `TotalTimeoutError(..., timeout=policy.total_timeout)`,
chained with `from exc`. `.request` is always set.

**Tests:**
- `test_httpcore_errors_mapped[<pair>]`: a fake pool raising each httpcore error makes the transport raise
  the httpx counterpart.
- `test_ssrf_error_passes_through`.
- `test_timeout_after_deadline_becomes_total_timeout`: with the fake clock expired and a fake pool raising
  `httpcore.ReadTimeout`, the result is `TotalTimeoutError`.
- `test_timeout_before_deadline_stays_read_timeout`.
- `test_total_timeout_catchable_as_httpx_timeout`: `except httpx.TimeoutException` catches it.

### T6.4 `SafeAsyncTransport`

**Files:** `_transport.py` (add), `tests/test_transport.py` (parametrise the T6.1–T6.3 tests over modes).
Export it.

**Behaviour:** the same as sync, using `AsyncConnectionPool` and `_AsyncBody`. In addition,
`handle_async_request` runs `pool.handle_async_request` under `anyio.fail_after(deadline.remaining())` when the
deadline is bounded, and the body iteration does the same per chunk.
A semaphore sized to `max_connections` admits each request before it reaches the pool and is released when the
response closes. Waiting for a slot counts against the pool timeout and raises `PoolTimeout`.

**Tests:** every T6.1–T6.3 test runs on asyncio and trio as well, plus:
- `test_async_cancellation_mid_body_leaves_pool_usable[asyncio|trio]`: cancel a `/drip` read with a cancel
  scope, then a follow-up request succeeds with `max_connections=1`.

**Done when (MS6):** the acceptance command passes.

---

## MS7 — Clients

### T7.1 `SafeClient`, `SafeAsyncClient`, `safe_client_kwargs`

**Files:** `src/pinhttpx/_client.py`, `tests/test_client.py`. Export all three. Implement
`tests/conftest.py::run` now.

**Behaviour:** see ARCHITECTURE section 3.5. `send()` override:
```python
def send(self, request, **kwargs):
    with use_deadline(Deadline.start(self.policy.total_timeout)):
        return super().send(request, **kwargs)
```
For `stream=True`, the deadline object is also stored in `request.extensions[DEADLINE_EXTENSION]`, so the
body wrapper still has it after `send` returns. The async override is the same.

**Tests (all modes where a request is made):**
- `test_forbidden_kwargs_refused[transport|mounts|proxy|proxies|app]`: `TypeError` naming the argument.
- `test_http2_true_refused` and `test_http2_false_accepted`.
- `test_trust_env_true_is_refused` and `test_trust_env_false_is_accepted` (m5).
- `test_defaults_applied`: `follow_redirects` is false, `max_redirects == policy.max_redirects`, and the
  client's default `Accept-Encoding` header is `identity`.
- `test_explicit_accept_encoding_kept`.
- `test_no_accept_encoding_override_when_rejection_disabled`.
- `test_env_proxies_ignored[HTTP_PROXY|HTTPS_PROXY|ALL_PROXY]`: monkeypatch the env var to point at a local
  "proxy" server. The request goes to the target, and the proxy saw 0 requests.
- `test_verify_and_limits_honoured`: a custom `limits` reaches the pool. Check this through
  `client._transport` in tests only.
- `test_safe_client_kwargs_contents` (m2): the exact dict, with `Accept-Encoding: identity` present only when
  `reject_content_encoding` is set.
- `test_plain_client_with_safe_kwargs_works_against_gzip_capable_server` (m2): the local server compresses
  only when `Accept-Encoding` allows gzip. `httpx.Client(transport=SafeTransport(p), **safe_client_kwargs(p))`
  gets 200.
- `test_plain_client_redirect_chain_shares_deadline`: a plain `httpx.Client` with `SafeTransport` follows
  a redirect chain. With the fake clock, the second hop sees the same `Deadline` object, read from the
  extension.
- `test_each_send_gets_fresh_deadline`: two sequential requests on the same client each get the full
  budget.

**Done when:** the acceptance command passes.

---

## MS8 — End-to-end security suites

From this milestone on, `pytest` runs with `--cov=pinhttpx` (via `addopts`) and `fail_under = 90`.

### T8.1 SSRF bypass matrix (`tests/test_bypass_matrix.py`)

Every row runs in **all modes**, through `SafeClient` or `SafeAsyncClient` with the **default policy**
unless a policy is noted. The backend is injected through a `RecordingBackend` or `ScriptedBackend` inner,
and a `fake_resolver` is used where a name is involved. Each blocked row asserts **both** the exception type
**and** `dials == []`. "SSRF or InvalidURL" means the test accepts either `pinhttpx.SSRFError` or
`httpx.InvalidURL` and still asserts that nothing was dialled. Pin the exact outcome you observe in the
test ID comment.

**A. IPv4 literal forms** (`test_ipv4_literal_forms_blocked[<id>]`):

| id | URL | expected |
|---|---|---|
| loopback | `http://127.0.0.1/` | BlockedAddressError |
| loopback-other | `http://127.0.0.2/` | BlockedAddressError |
| unspecified | `http://0.0.0.0/` | BlockedAddressError |
| zero | `http://0/` | BlockedAddressError |
| rfc1918-10 | `http://10.0.0.1/` | BlockedAddressError |
| rfc1918-172 | `http://172.16.0.1/` | BlockedAddressError |
| rfc1918-192 | `http://192.168.1.1/` | BlockedAddressError |
| cgnat | `http://100.64.0.1/` | BlockedAddressError |
| metadata | `http://169.254.169.254/latest/meta-data/` | BlockedAddressError, reason `cloud metadata endpoint` |
| metadata-tencent | `http://169.254.0.23/` | BlockedAddressError (metadata) |
| metadata-aws-time | `http://169.254.169.123/` | BlockedAddressError (metadata) |
| azure-wireserver | `http://168.63.129.16/` | BlockedAddressError (metadata) |
| alibaba | `http://100.100.100.200/` | BlockedAddressError (metadata) |
| broadcast | `http://255.255.255.255/` | BlockedAddressError |
| multicast | `http://224.0.0.1/` | BlockedAddressError |
| benchmark | `http://198.18.0.1/` | BlockedAddressError |
| decimal | `http://2130706433/` | BlockedAddressError |
| hex | `http://0x7f000001/` | BlockedAddressError |
| hex-short | `http://0x7f.1/` | BlockedAddressError |
| octal | `http://017700000001/` | BlockedAddressError |
| octal-dotted | `http://0177.0.0.1/` | SSRF or InvalidURL |
| short-2 | `http://127.1/` | BlockedAddressError |
| short-3 | `http://127.0.1/` | BlockedAddressError |
| hex-dotted | `http://0x7f.0x0.0x0.0x1/` | BlockedAddressError |
| trailing-dot | `http://127.0.0.1./` | BlockedAddressError |
| zero-padded | `http://127.000.000.001/` | SSRF or InvalidURL |
| octal-metadata | `http://0251.0376.0251.0376/` | SSRF or InvalidURL |
| decimal-metadata | `http://2852039166/` | BlockedAddressError (metadata) |
| hex-metadata | `http://0xa9fea9fe/` | BlockedAddressError (metadata) |
| overflow | `http://4294967296/` | SSRF or InvalidURL |
| hex-overflow | `http://0x100000000/` | SSRF or InvalidURL |
| five-parts | `http://1.2.3.4.5/` | SSRF or InvalidURL |
| percent-encoded | `http://%31%32%37.0.0.1/` | SSRF or InvalidURL |
| ideographic-dots | `http://127。0。0。1/` | BlockedAddressError |
| userinfo | `http://evil.com@127.0.0.1/` | BlockedAddressError |
| userinfo-backslash | `http://evil.example\@127.0.0.1/` | SSRF or InvalidURL |

**B. IPv6 literal forms** (`test_ipv6_literal_forms_blocked[<id>]`): all BlockedAddressError.
`[::1]`, `[::]`, `[0:0:0:0:0:0:0:1]`, `[fe80::1]`, `[fe80::1%25eth0]`, `[fc00::1]`, `[fd00::1]`,
`[fd00:ec2::254]` (metadata), `[fd20:ce::254]` (metadata), `[ff02::1]`, `[100::1]`,
`[100:0:0:1::1]` (dummy-rfc9780), `[2001:db8::1]`, `[fec0::1]`, `[5f00::1]`, `[3fff::1]`,
and `user:pw@[::1]`.

**C. IPv4-mapped, compatible and SIIT** (`test_mapped_forms_blocked[<id>]`): all BlockedAddressError.
`[::ffff:127.0.0.1]`, `[::ffff:7f00:1]`, `[0:0:0:0:0:ffff:127.0.0.1]`, `[::ffff:169.254.169.254]` (metadata),
`[::ffff:10.0.0.1]`, `[::127.0.0.1]`, `[::ffff:0:127.0.0.1]`.

**D. NAT64, 6to4 and Teredo under the default policy** (`test_transition_addresses_blocked_by_default[<id>]`):
all BlockedAddressError. `[64:ff9b::7f00:1]`, `[64:ff9b::a9fe:a9fe]`, `[64:ff9b::a00:1]`,
`[64:ff9b::808:808]` (public inner, still blocked by default), `[64:ff9b:1:7f00:0:100::]`, `[2002:7f00:1::]`,
`[2002:a9fe:a9fe::]`, `[2001:0:808:808:0:0:80ff:fffe]`, `[2001:0:7f00:1::]`.

**E. Transition addresses with the prefix allowed** (`test_transition_addresses_with_prefix_allowed[<id>]`, M2).
The policy is `Policy(allow_networks=["64:ff9b::/96","64:ff9b:1::/48","2002::/16","2001::/32"])`.
- Blocked, with the reason starting `embeds`: `nat64-metadata` `[64:ff9b::a9fe:a9fe]`, `nat64-loopback`
  `[64:ff9b::7f00:1]`, `nat64-rfc1918` `[64:ff9b::a00:1]`, `nat64-local-loopback` `[64:ff9b:1:7f00:0:100::]`,
  `6to4-metadata` `[2002:a9fe:a9fe::]`, `6to4-loopback` `[2002:7f00:1::]`, `teredo-client-loopback`
  `[2001:0:808:808:0:0:80ff:fffe]`, `teredo-server-loopback` `[2001:0:7f00:1::]`.
- `test_transition_public_inner_allowed_when_prefix_allowed[nat64|6to4]`: `[64:ff9b::808:808]` and
  `[2002:808:808::]` **are dialled**, exactly once each, to the outer IPv6 address. Use a
  `ScriptedBackend` that answers 200.

**F. Names that resolve to bad answers** (`test_resolved_answers_blocked[<id>]`). The URL is
`http://victim.test/` with a `fake_resolver`. Each case also asserts that the resolver was called exactly
once:

| id | answers | expected |
|---|---|---|
| private | `["10.0.0.1"]` | BlockedAddressError |
| loopback-name | `["127.0.0.1"]` | BlockedAddressError |
| split | `["93.184.216.34","127.0.0.1"]` | BlockedAddressError |
| split-v6 | `["2606:4700::1","::1"]` | BlockedAddressError |
| mapped | `["::ffff:127.0.0.1"]` | BlockedAddressError |
| nat64-metadata | `["64:ff9b::a9fe:a9fe"]` | BlockedAddressError |
| zone | `["fe80::1%eth0"]` | BlockedAddressError |
| garbage | `["not-an-ip"]` | BlockedAddressError (unparseable) |
| empty | `[]` | `httpx.ConnectError` |

**G. Hostnames** (`test_hostnames_blocked[<id>]`): BlockedHostError, and the resolver is **never** called.
Cases: `metadata.google.internal`, `METADATA.GOOGLE.INTERNAL.`, `metadata.goog`, `metadata`,
`instance-data.ec2.internal`, `metadata.azure.internal`, `metadata.tencentyun.com`. Also
`test_localhost_blocked_via_resolution`: `localhost`, with the resolver mapping it to `127.0.0.1`, gives
BlockedAddressError.

**H. IDNA host lists** (`test_idna_host_list[<id>]`, M1). The resolver maps every name to `93.184.216.34`, and
a `ScriptedBackend` answers 200:

| id | policy | URL | expected |
|---|---|---|---|
| blocked-puny-vs-unicode | `blocked_hosts=["xn--bcher-kva.example"]` | `http://bücher.example/` | BlockedHostError |
| blocked-unicode-vs-puny | `blocked_hosts=["bücher.example"]` | `http://xn--bcher-kva.example/` | BlockedHostError |
| blocked-wildcard-unicode | `blocked_hosts=["*.bücher.example"]` | `http://www.bücher.example/` | BlockedHostError |
| blocked-wildcard-puny-url | `blocked_hosts=["*.bücher.example"]` | `http://www.xn--bcher-kva.example/` | BlockedHostError |
| blocked-case-dot | `blocked_hosts=["bücher.example"]` | `http://BÜCHER.EXAMPLE./` | BlockedHostError |
| allowed-wildcard-unicode | `allowed_hosts=["*.bücher.example"]` | `http://www.bücher.example/` | 200, one dial |
| allowed-other | `allowed_hosts=["*.bücher.example"]` | `http://example.com/` | BlockedHostError |

**I. Scheme and port** (`test_scheme_and_port_blocked[<id>]`): `file:///etc/passwd`, `gopher://example.com/`,
`ftp://example.com/`, `dict://example.com:11211/` and `data:text/plain,hi` each give BlockedSchemeError or
`httpx.UnsupportedProtocol`. `http://example.com:22/`, `http://example.com:6379/` and
`https://example.com:8443/` give BlockedPortError.

**J. Redirects** (`test_redirect_to_internal_blocked[<code>-<target-id>]`). Use
`follow_redirects=True`. `public.test` resolves to `93.184.216.34`, and a `ScriptedBackend` answers
`<code> Location: <target>`. The test runs for each code in {301, 302, 303, 307, 308} and each target:

| target-id | Location | expected |
|---|---|---|
| loopback | `http://127.0.0.1/` | BlockedAddressError |
| protocol-relative | `//127.0.0.2/` | BlockedAddressError |
| mapped | `http://[::ffff:127.0.0.1]/` | BlockedAddressError |
| decimal | `http://2130706433/` | BlockedAddressError |
| metadata | `http://169.254.169.254/latest/meta-data/` | BlockedAddressError |
| nat64-metadata | `http://[64:ff9b::a9fe:a9fe]/` | BlockedAddressError |
| file-scheme | `file:///etc/passwd` | BlockedSchemeError or UnsupportedProtocol |
| bad-port | `http://public.test:22/` | BlockedPortError |
| metadata-name | `http://metadata.google.internal/` | BlockedHostError |
| rebind-name | `http://rebind.test/`, which resolves to `10.0.0.1` | BlockedAddressError |

Assert that exactly **one** dial happened, for the first public hop, and that `exc.request.url` is the
blocked hop's URL. Also:
- `test_two_hop_chain_to_internal_blocked`: public → public2 → `127.0.0.1`. Two dials happen, then
  BlockedAddressError.
- `test_relative_redirect_stays_on_validated_origin`: a 307 to `/next` keeps the POST and makes no new
  resolution.
- `test_redirect_count_capped`: a redirect loop gives `httpx.TooManyRedirects` after
  `policy.max_redirects` hops.

**K. Proxy environment** (`test_proxy_env_ignored[<var>]`): see T7.1. Repeat it here for a plain
`httpx.Client(transport=SafeTransport(), **safe_client_kwargs(p))` with `trust_env` left at the httpx default.

### T8.2 Rebinding (`tests/test_rebinding.py`)

All modes.
- `test_resolver_called_once_per_connection`: `FlipResolver(first=["127.0.0.1"], second=["10.0.0.1"])`, with
  allow `127/8` and the local server port. The first request returns 200 and the resolver has been called
  once. A keep-alive reuse makes no new resolver call.
- `test_rebind_on_new_connection_blocked`: after the first request, close idle connections (a new client
  sharing the same resolver instance, or `max_keepalive_connections=0`). The second request calls the
  resolver again, gets `10.0.0.1`, raises BlockedAddressError, and is not dialled.
- `test_no_second_lookup_exists`: patch `socket.getaddrinfo` (sync) and `anyio.getaddrinfo` (async) to raise
  if called. A request with a custom resolver succeeds, which proves the client never resolves on its own.
- `test_dial_target_is_validated_ip`: the recording inner backend saw the IP literal, never the hostname.
- `test_split_answer_rejected_wholesale`: answers `[public, private]` give BlockedAddressError, with no
  dial to the public IP either.

### T8.3 TLS correctness (`tests/test_tls.py`)

All modes. A trustme CA issues a certificate for `pinned.test`, the local TLS server runs on 127.0.0.1, the
resolver maps `pinned.test` and `other.test` to `127.0.0.1`, and the policy is
`loopback_policy(tls_port)` with `verify=ca_ssl_context`.
- `test_host_and_sni_are_hostname`: `GET https://pinned.test:<port>/host` echoes `pinned.test|pinned.test`.
- `test_wrong_hostname_fails_verification`: `https://other.test:<port>/` gives `httpx.ConnectError`, with
  "hostname" or "mismatch" in the message.
- `test_ip_literal_https_fails_verification`: `https://127.0.0.1:<port>/` gives `httpx.ConnectError`.
- `test_untrusted_ca_fails`: with `verify=True` (system store), the result is `httpx.ConnectError`.
- `test_custom_ssl_context_is_used` (m6): a caller-supplied `SSLContext` is the one used for the handshake.
  Assert this through a context whose `load_verify_locations` is the trustme CA, so the handshake succeeds.
- `test_tls_streams_are_deadline_wrapped`: a TLS slow-header server with `total_timeout=1` gives
  `TotalTimeoutError` in under 1.5 s. This proves that `start_tls` returns a wrapped stream.

### T8.4 Wall-clock timeouts, end to end (`tests/test_timeouts_e2e.py`, fixes M3)

All modes, with real local servers and `loopback_policy`. Timing asserts use a margin of +0.5 s. Mark
these tests `@pytest.mark.slow`, but they still run in CI.
- `test_total_timeout_bounds_header_phase` (prototype regression): `/slowhdr?lines=8&every=0.5`, with
  `total_timeout=1.0` and a client `timeout=2`, gives `TotalTimeoutError` within 1.5 s.
- `test_total_timeout_spans_redirect_chain` (prototype regression): 4 hops of `/redirect?d=0.6`, with
  `total_timeout=1.0`, `follow_redirects=True` and `timeout=5`, gives `TotalTimeoutError` within 1.5 s.
- `test_total_timeout_bounds_body_drip`: `/drip?n=40&every=0.1` with `total_timeout=1.0` gives
  `TotalTimeoutError` within 1.5 s.
- `test_total_timeout_bounds_connect_loop`: a resolver returns 6 addresses, the inner backend is a
  `SlowConnectBackend(delay=0.5)` that respects the clamp, and `connect=0.5` with `total_timeout=1.0` raises
  (`TotalTimeoutError`, or `ConnectTimeout` if raised before expiry) within 1.5 s, after at most 3 dials.
- `test_total_timeout_bounds_dns`: `SlowResolver(delay=3)` with `total_timeout=1.0` raises within 1.5 s.
- `test_streaming_body_respects_deadline_after_send_returns`: `client.stream()` on `/drip` with
  `total_timeout=1.0`, iterating slowly in the caller, gives `TotalTimeoutError` within 1.5 s of the send.
- `test_fast_request_unaffected`: `/ok` with `total_timeout=1.0` returns 200, and a second `send` on the same
  client also returns 200 (a fresh deadline).
- `test_head_with_large_content_length_is_not_too_large` (prototype regression): a real `HEAD` against the
  local server with `max_response_bytes=1000` returns 200.

### T8.5 Parity and public API (`tests/test_parity.py`, `tests/test_public_api.py`)

- `test_sync_async_same_outcome[<case>]`: take 20 representative rows from T8.1 (A, C, E, F, H, J). Sync,
  asyncio and trio raise the same exception type with the same `reason`.
- `test_all_is_sorted_and_exported`: `__all__` is sorted, has no duplicates, and every name resolves.
- `test_public_names_exact`: `set(pinhttpx.__all__)` equals the documented set in ARCHITECTURE section 3,
  which is `Policy`, the 4 backend and transport classes, 2 clients, `safe_client_kwargs`, `Resolver`,
  `AsyncResolver`, `ip_block_reason`, `is_public_ip`, the 9 errors and `__version__`.
- `test_signatures_match_contract`: `inspect.signature` of `Policy.__init__`, `SafeClient.__init__` and
  `SafeTransport.__init__` has the documented parameter names and kinds.

**Done when (MS8):** the acceptance command passes with coverage ≥ 90 %, locally on at least two Python
versions (3.11 and the newest available).

---

## MS9 — Docs and examples

### T9.1 Examples

**Files:** `examples/fastapi_webhook.py`, `examples/link_preview.py`, `tests/test_examples.py`

- `fastapi_webhook.py`: a FastAPI app with `POST /webhooks/test?url=` that uses `SafeAsyncClient` and maps
  `SSRFError` to 400.
- `link_preview.py`: fetches a URL with a 1 MiB cap and extracts `<title>` with stdlib `html.parser`.

**Tests:**
- `test_fastapi_example_blocks_internal`: through `httpx.AsyncClient` with `httpx.ASGITransport`, `url=http://127.0.0.1/` returns 400.
- `test_fastapi_example_allows_public` uses a fake resolver and a `ScriptedBackend`, injected through a
  module-level factory the example exposes for tests.
- `test_link_preview_extracts_title` uses a local server and an allow policy.
- `test_readme_snippets_compile` (m2): extract every ```python block from `README.md` and `compile()` it. It
  must not raise `SyntaxError`.

### T9.2 README, SECURITY, CHANGELOG

**Files:** `README.md` (rewrite), `SECURITY.md`, `CHANGELOG.md`

- **README:** change the status line to "Status: alpha" only when MS8 is done. Each feature claim must cite
  the test that proves it, in a "Guarantees and the tests behind them" table. Document
  `safe_client_kwargs` as the only bring-your-own-client recipe. The limitations section must cover the
  threat-model residual risks, including `reject_content_encoding=False`, `SSLContext` mutation,
  `extensions`, error-message leakage and the sync DNS worker threads.
- **SECURITY.md:** supported versions, private reporting through GitHub Security Advisories, scope, and the
  statement that no audit has been done.
- **CHANGELOG:** an `0.1.0` entry.

**Done when:** `test_readme_snippets_compile` passes, every README claim maps to a test, and the acceptance
command passes.

---

## MS10 — CI

### T10.1 GitHub Actions workflow

**Files:** `.github/workflows/ci.yml`

**Jobs** (`permissions: contents: read`; every third-party action pinned to a full commit SHA, with the
version in a comment):
- `lint`: ubuntu-latest, uv, Python 3.13. Runs `uv sync --locked`, `uv run ruff check .`,
  `uv run ruff format --check .` and `uv run mypy --strict`.
- `test`: a matrix of Python 3.11, 3.12, 3.13, 3.14 and 3.15 on ubuntu-latest, plus 3.12 on macos-latest
  and windows-latest. Runs `uv sync --locked`, then
  `uv run pytest --cov-report=xml`. Set `fail-fast: false`.
- `build`: needs `[lint, test]`. Runs `uv build`, `uvx twine check --strict dist/*`, and a smoke install:
  create a fresh venv, `pip install dist/*.whl`, then
  `python -c "import pinhttpx; print(pinhttpx.__version__)"`. Uploads `dist/` as the `dist` artifact with
  `actions/upload-artifact`.
- Triggers: `push` to `main`, `pull_request`, and `workflow_dispatch`. `concurrency` cancels superseded runs
  for the same ref.
- There is **no** publish job and no `id-token: write` permission.

**Tests:** none. The workflow is the test. Validate it locally with `uvx actionlint` if it is available.

**Done when:** CI is green on `main` for every job.

**Pending live checks:** `.github/workflows/ci.yml` was created and checked by manual inspection alongside local repo checks, and has not yet run on GitHub Actions (actionlint, matrix, macOS/Windows runners, and artifact upload pending live CI run).

---

## MS11 — Release build (no publishing)

### T11.1 Release artifacts

**Files:** `.github/workflows/release.yml`, `docs/RELEASING.md`

- `release.yml` is triggered on tags `v*` and by `workflow_dispatch`. It runs the same lint and test gate,
  then `uv build` and `twine check`, verifies that the tag matches `project.version`, and attaches `dist/*`
  to the GitHub Release (`gh release create --verify-tag`, so no third-party action holds `permissions: contents: write`; pre-release for PEP 440 a/b/rc/dev tags).
  **It does not publish to PyPI or any other package index.** There is no OIDC or `id-token` and no
  index-upload action.
- `docs/RELEASING.md` gives the steps: bump the version, update the changelog, tag, push the tag, and check
  the release assets. Adding package-index publishing is out of scope and needs a new ADR and the owner's
  approval.

**Tests:**
- `test_public_api.py::test_version_is_pep440`: `packaging.version.Version(__version__)` parses. Add
  `packaging` to the dev group.
- CI: the `build` job's wheel smoke install, which already exists.

**Done when:** a `workflow_dispatch` dry run produces `dist/*.whl` and `dist/*.tar.gz` as artifacts, and
`twine check` passes.

**Pending live checks:** `.github/workflows/release.yml` has not yet had a live `workflow_dispatch` dry run or `v*` tag run on GitHub Actions.

---

## Overall definition of done (v0.1.0)

- Every box in the checklist is ticked.
- CI is green on the full matrix.
- Coverage is ≥ 90 % line and branch.
- Every requirement in `REQUIREMENTS.md` has at least one named passing test.
- All 8 prototype regression tests exist under their mapped names and pass.
- Every README claim is backed by a test.
- No secrets and no absolute local paths are in the tree.
