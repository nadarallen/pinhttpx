# Review: MS1 / T1.1 exception hierarchy

- Branch: `t3/ms1-exception-hierarchy`, commit `34e2700` on `main` (`294f37c`)
- Reviewer: independent qa-reviewer
- Contract: `docs/ARCHITECTURE.md` section 7, `docs/plans/IMPLEMENTATION_PLAN.md` "MS1 — Errors", `AGENTS.md`
- Verdict: **approve with fixes**. No blockers. One should-fix (pickle/copy), which is cheap to do now and
  awkward to retrofit after the transport starts raising these errors.

## Verification (run by reviewer)

| Command | Result |
|---|---|
| `uv run ruff check .` | All checks passed |
| `uv run ruff format --check .` | 11 files already formatted |
| `uv run mypy --strict` | no issues, 9 source files |
| `uv run pytest` | 49 passed (32 in `tests/test_errors.py`) |
| `pytest tests/test_errors.py --collect-only -o addopts=""` | 32 ids, all plan names present |
| `git diff main..HEAD --name-only` | only the 5 owned paths |
| `git diff main..HEAD -- pyproject.toml uv.lock` | empty (no new dependencies) |
| `git log -p main..HEAD` grep for home paths / emails | no hits |
| probe script: pickle / copy / deepcopy of each class | 7 of 9 classes fail (see S1) |
| probe: `ProcessPoolExecutor` worker raising `BlockedPortError` | parent gets `BrokenProcessPool` instead of the error |

## Contract conformance (all OK)

- All 9 classes exist; ARCHITECTURE 7 tree matches exactly. Each subclasses `SSRFError` and `httpx.TransportError`.
- Signatures match the plan line for line: message positional, attributes keyword-only, `request=None`
  keyword-only last. `BlockedAddressError(host, address, reason, *, request=None)` positional as specified.
- `BlockedAddressError` message is exactly `f"{host!r} resolves to {address}, which is blocked ({reason})"`
  (`src/pinhttpx/_errors.py:79`) and the test asserts the exact string.
- `TotalTimeoutError.__mro__` = `(TotalTimeoutError, SSRFError, TimeoutException, TransportError,
  RequestError, HTTPError, Exception, ...)`: consistent linearisation, `SSRFError` before
  `TimeoutException`; `except httpx.TransportError` and `except httpx.TimeoutException` both catch it.
  The cooperative `super().__init__(message, request=request)` reaches `httpx.RequestError.__init__` once.
- `.request` is not overridden anywhere (only `httpx.HTTPError` defines it in the MRO); unset raises
  `RuntimeError`, setter works. Tested for every class.
- `str()` gives the message; `repr()` is httpx-style `ClassName('message')`. `host!r` escapes control
  characters in attacker-influenced hostnames, which is good for log hygiene.
- Exports: all 9 imported in `src/pinhttpx/__init__.py`, `__all__` sorted (ruff passes); `_errors.__all__` too.
- No private httpx/httpcore imports (`test_no_private_httpx_imports` passes).
- Every test has a requirement docstring (`FR-12`, `FR-12 / FR-17`); IDs exist in `docs/REQUIREMENTS.md`.
- Plan checkbox ticked; CHANGELOG entry added.

## Findings

### S1 (should-fix) Errors with required keyword attributes cannot be pickled, copied or deep-copied

- Where: `src/pinhttpx/_errors.py:27-131` (every subclass with an extra required argument).
- Scenario: `BaseException.__reduce__` returns `(cls, self.args, self.__dict__)` with `args == (message,)`.
  Unpickling calls `cls(message)`, which fails with `TypeError: ... missing 1 required keyword-only
  argument: 'scheme'` (or `address`/`reason` for `BlockedAddressError`, whose message is also not its first
  argument). Affects `BlockedSchemeError`, `BlockedPortError`, `BlockedHostError`, `BlockedAddressError`,
  `ResponseTooLargeError`, `UnsupportedContentEncodingError`, `TotalTimeoutError`. `SSRFError` and
  `BlockedRequestError` are fine. Plain `httpx.ConnectError(..., request=req)` round-trips, so this is a
  regression versus httpx's own errors.
- Impact: an SSRF block raised inside `ProcessPoolExecutor`, `multiprocessing`, Celery/RQ workers, or
  anything that `copy.copy`s exceptions turns into `BrokenProcessPool` / an unrelated `TypeError`,
  hiding the security decision. Verified with a `ProcessPoolExecutor` probe.
- Fix (one place, in `SSRFError`):

  ```python
  def _rebuild(cls: type[SSRFError], args: tuple[object, ...], state: dict[str, object]) -> SSRFError:
      obj = cls.__new__(cls)
      Exception.__init__(obj, *args)
      obj.__dict__.update(state)
      return obj

  class SSRFError(httpx.TransportError):
      def __reduce__(self) -> tuple[object, ...]:
          return (_rebuild, (type(self), self.args, self.__dict__))
  ```

  `__dict__` already carries `_request` and the extra attributes, so `.request` semantics survive
  (unset stays `None` and still raises `RuntimeError`).
- Proposed failing test (`tests/test_errors.py`):

  ```python
  @pytest.mark.parametrize("cls", [pytest.param(c, id=c.__name__) for c in ALL_ERROR_CLASSES])
  def test_error_pickle_roundtrip(cls: type[SSRFError]) -> None:
      """FR-12"""
      req = httpx.Request("GET", "https://example.com/")
      err = _make_error(cls, request=req)
      for clone in (pickle.loads(pickle.dumps(err)), copy.copy(err), copy.deepcopy(err)):
          assert type(clone) is cls
          assert str(clone) == str(err)
          assert {k: v for k, v in vars(clone).items() if k != "_request"} == \
                 {k: v for k, v in vars(err).items() if k != "_request"}
          assert str(clone.request.url) == "https://example.com/"
  ```

  This is beyond the plan's literal test list; if the coordinator prefers, record it as a plan addendum
  under T1.1 rather than a silent extra.

### N1 (nit) Two `test_error_attributes_roundtrip` cases are vacuous

- Where: `tests/test_errors.py:112-115` (`SSRFError`, `{}`) and `:137-140` (`BlockedRequestError`, `{}`).
- The loop over an empty dict asserts nothing. Harmless (the classes have no extra attributes) but they
  pad the count. Fix: drop them, or assert `str(err) == "<message>"` so the case checks something.

### N2 (nit) Parametrize ids differ slightly from `[<cls>]`

- Where: `tests/test_errors.py:143-166` (`ResponseTooLargeError-streamed`, `-content-length`,
  `TotalTimeoutError-bounded`, `-none`). Still identifiable by class name and covers the `None` cases the
  architecture mentions; acceptable, mention only for plan traceability.

### N3 (nit) `test_ssrf_error_is_httpx_http_error` uses `pytest.raises` instead of `except`

- Where: `tests/test_errors.py:76-79`. Equivalent semantics (isinstance check); fine as is.

### N4 (nit) No test that the exception classes are reachable as `pinhttpx.<Name>` via `__all__`

- `tests/test_errors.py` imports them from `pinhttpx`, which already proves the export. Optional: add
  `set(pinhttpx.__all__) >= {...}` in `test_public_api.py` later (T8 public-API work).

## Forward-looking (later milestones)

- Transport raising with `request=`: every constructor accepts `request` keyword-only; ARCHITECTURE 7
  ("every error raised from the transport has `.request` set") is achievable. Errors raised deep in
  `_resolve`/`_backend` before the request is known can set `err.request = req` later; the setter works.
- httpcore translation: our classes are not httpcore exceptions, so httpx's `map_httpcore_exceptions`
  will not rewrap them, and httpcore's pool retry (only `httpcore.ConnectError`/`ConnectTimeout`) will not
  retry them. No hindrance found. Note for T5/T6: when raised from inside the network backend, httpcore may
  close the connection but propagates the exception object unchanged; verify `.request` gets set at the
  transport boundary (catch `SSRFError` without `.request` and attach it), since the backend has no request.
- `TotalTimeoutError` being an `httpx.TimeoutException` means callers catching `httpx.TimeoutException`
  for retry loops will also retry on total-deadline expiry. That is the contract (FR-17); just document it.
- `str(BlockedAddressError)` contains the resolved IP (ARCHITECTURE 7 requires the docs to warn about it);
  that docs warning is not yet present, which is expected before MS8.
