# MS9 review: docs and examples (t3/pinhttpx-ms9, f830666, base t3/pinhttpx-ms8)

Verdict: **APPROVE WITH FIXES**. No blockers or majors.

## Verification (run here, offline)
- `ruff check .` passed; `ruff format --check .` 39 files formatted; `mypy --strict` 35 files clean.
- `pytest`: 1374 passed, 1 xfailed, 1 xpassed (F1 test), coverage 96.77%.
- All README python blocks executed against a local server (scratch script, since deleted). As written they
  refuse the loopback URL; with a loopback-allowing Policy the client names and signatures work.
- link_preview: 1 MiB cap trips while streaming (received 1,072,128 of a 16 MiB body); redirect to metadata blocked.
- fastapi_webhook: SSRF targets return 400 with `{"detail":"URL not allowed"}`; no internal text leaked.
- `uv build --offline`: wheel holds only `pinhttpx/` and dist-info. The sdist includes examples/ (and AGENTS.md, uv.lock).
- README guarantee table: cited tests exist and were read; they support the rows (gaps below).
- Test factory is a plain `SafeAsyncClient()` replaced by monkeypatch; no production backdoor.
- SECURITY.md, CHANGELOG (Unreleased / "Planned for 0.1.0", no date), no version bump: match the brief.
- Limitations cover all five plan-listed residual risks and F1.

## Minor
1. `README.md:150-154` F1 names only deadline contention. docs/research/ms7-ms11-preflight.md F1 also records
   caller `task.cancel()` leaking 5/5 slots and asks for it to be documented. "Recreate after TotalTimeoutError"
   does not cover that trigger (nor `wait_for` or a client disconnect). `SafeAsyncTransport` with a
   bring-your-own `AsyncClient` shares the pool. My short asyncio cancel probe left 0 stuck slots, so the
   cancel trigger is research evidence, not reproduced here. Fix: add one sentence.
2. `examples/fastapi_webhook.py:21-24` only `SSRFError` is caught. `?url=http://nonexistent.invalid/` gives 500
   (`httpx.ConnectError`); `?url=http://xn--a/` gives 500 (`idna.core.InvalidCodepoint`, raised by httpx in
   `build_request`, outside `SSRFError`). The body is generic, so nothing leaks. Fix: map `ValueError` /
   `httpx.InvalidURL` to 400 and `httpx.HTTPError` to 502. Proposed failing test (tests/test_examples.py):
   ```python
   @pytest.mark.parametrize("url", ["http://xn--a/"])
   def test_fastapi_example_rejects_malformed_host(url: str) -> None:
       async def _run() -> httpx.Response:
           t = httpx.ASGITransport(app=fastapi_webhook.app, raise_app_exceptions=False)
           async with httpx.AsyncClient(transport=t, base_url="http://testserver") as c:
               return await c.post("/webhooks/test", params={"url": url})

       assert anyio.run(_run, backend="asyncio").status_code == 400
   ```
3. `SECURITY.md:39-41` says compressed responses are refused "including on redirect hops". The code does this
   (`_transport.py`, `_response_header_error` runs per hop) but no test sends a compressed 3xx; AGENTS.md
   forbids untested claims. Proposed test: scripted `302` with `Location` and `Content-Encoding: gzip`,
   `follow_redirects=True`, expect `UnsupportedContentEncodingError` and one dial (passes today by inspection, unrun).
4. `tests/test_examples.py:92-101` nothing tests the link_preview 1 MiB default cap (the T9.1 requirement). Proposed:
   serve a body over 1 MiB, call `fetch_title` with `_ONE_MIB` lowered by monkeypatch or the default policy
   patched to allow loopback, expect `ResponseTooLargeError`.
5. `README.md:133` metadata row: hostname tests use only the default Policy. I checked that
   `allowed_hosts` + `allow_networks` cannot unlock `metadata.google.internal`, but no test asserts it.

## Nits
- `README.md:49` first snippet imports unused `Policy`.
- `README.md:125` "complete runnable examples": neither has a `__main__`; FastAPI/uvicorn are not dependencies.
- `README.md:166-168` async resolution (`anyio.getaddrinfo`) also leaves OS lookups on worker threads; only `SafeClient` is named.

## Unverified
- GitHub private vulnerability reporting being enabled for the advisory URL (no network).
- Python 3.10 and other versions; only 3.13.18 run.
