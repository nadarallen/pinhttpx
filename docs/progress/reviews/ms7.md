# Review: MS7 clients (T7.1)

Branch `t3/pinhttpx-ms7`, commits b6330be and 8f60974 against `main`. httpx 0.29.0.

## Verdict: APPROVE WITH FIXES

No security bypass found and no runtime bug in the client code. One major test gap.

## Checks run

- `uv run --offline ruff check .`: passed
- `uv run --offline ruff format --check .`: 27 files formatted
- `uv run --offline mypy --strict`: no issues, 25 source files
- `uv run --offline pytest`: 773 passed (53 in `tests/test_client.py`)

## Findings

### Major 1: nothing tests the deadline scope opened by `send()`
`src/pinhttpx/_client.py:112` (sync), `:160` (async); `tests/test_client.py` `test_each_send_gets_fresh_deadline`.

Mutation: removing `use_deadline(deadline)` from either `send`, or from both, leaves all 53 client tests green.
The planned test builds a new `Request` for each send and uses `stream=True`, so the transport fallback gives
the same result without the override.

Failure if it regresses: `req = client.build_request(...); client.send(req)`, wait past `total_timeout`,
`client.send(req)` raises `TotalTimeoutError` because the transport reuses the deadline it stored in
`req.extensions`.

Proposed test (passes on 8f60974, 6 cases; with both scopes removed, the 3 `stream=False` cases fail):

```python
@pytest.mark.parametrize("stream", [False, True])
def test_reused_request_gets_fresh_deadline(
    mode: str, http_srv: ServerInfo, fake_clock: _FakeClock, stream: bool
) -> None:
    """FR-17: the same Request object sent twice gets the full budget each time."""
    policy = _loopback_policy(http_srv.port, total_timeout=5.0)
    url = http_srv.url("/ok")
    if mode == "sync":
        with SafeClient(policy) as client:
            req = client.build_request("GET", url)
            for _ in range(2):
                resp = client.send(req, stream=stream)
                resp.read()
                resp.close()
                fake_clock.advance(10.0)
    else:

        async def _run() -> None:
            async with SafeAsyncClient(policy) as client:
                req = client.build_request("GET", url)
                for _ in range(2):
                    resp = await client.send(req, stream=stream)
                    await resp.aread()
                    await resp.aclose()
                    fake_clock.advance(10.0)

        anyio.run(_run, backend=mode)
```

### Minor 1: `cert=` and `http1=False` are accepted and silently ignored
`src/pinhttpx/_client.py:20-37`. httpx ignores both when `transport=` is given. A caller passing a client
certificate believes mTLS is configured, but none is sent (callers can use `verify=ssl_context`).
Fix: raise `TypeError`. This extends the FR-14 refusal list, so update ARCHITECTURE 3.5 too.

```python
@pytest.mark.parametrize("client_cls", _CLIENT_CLASSES)
@pytest.mark.parametrize("kwargs", [{"cert": "x.pem"}, {"http1": False}])
def test_ignored_transport_kwargs_refused(client_cls, kwargs) -> None:
    with pytest.raises(TypeError):
        client_cls(**kwargs)
```

### Minor 2: a plain `httpx.Client` cannot reuse a `Request` after `total_timeout`
`src/pinhttpx/_deadline.py` `resolve_deadline` (MS4/MS6 code, follows ARCHITECTURE 5).
Reproduced with `SafeTransport` + `safe_client_kwargs`: second `send(req)` after the budget raises
`TotalTimeoutError`. Fails closed. `SafeClient` is not affected. Document it in MS9, or decide on a contract change.

```python
def test_plain_client_reused_request_gets_fresh_deadline(http_srv, fake_clock):
    policy = _loopback_policy(http_srv.port, total_timeout=5.0)
    with httpx.Client(transport=SafeTransport(policy), **safe_client_kwargs(policy)) as client:
        req = client.build_request("GET", http_srv.url("/ok"))
        client.send(req)
        fake_clock.advance(10.0)
        assert client.send(req).status_code == 200  # fails today
```

### Minor 3: the `HTTPS_PROXY` case of `test_env_proxies_ignored` is vacuous
The request is `http://`, so `HTTPS_PROXY` never applies. Control: plain `httpx.get` with `HTTPS_PROXY` set to a
closed port returns 200. Use an `https://` target for that case, or assert on the transport and `_mounts`.
The test also does not clear `NO_PROXY`.

### Minor 4: CHANGELOG has no MS7 entry
`CHANGELOG.md`, "Unreleased". Earlier milestones each added one.

### Nit 1: removing `Accept-Encoding` in place
`del`, `pop` or `clear` on `client.headers` sends no `Accept-Encoding`, so a server may compress and the request
raises `UnsupportedContentEncodingError`. Fails closed; acceptable. Only assignment restores `identity`.

### Nit 2: `_client.py:52-54`
`if fset is not None` would silently drop a header assignment if httpx changed the property. Fail loudly instead.

## Probed, no issue

- `transport`, `mounts`, `proxy` (also with `None` or empty), `http2=True`, `trust_env=True`: refused.
  `network_backend=`: rejected by httpx.
- `client.trust_env = True`: `AttributeError`. `_mounts` is empty.
- `follow_redirects=True` (kwarg or attribute): allowed; a redirect to 169.254.169.254 raised
  `BlockedAddressError`.
- Replacing `client._transport` or overriding `_init_transport` in a subclass does swap the transport. This is
  deliberate private-API use and outside what a library can prevent.
- `timeout=httpx.Timeout(10.0)` is in ARCHITECTURE 3.5. It is per operation; the transport clamps it to the
  deadline (existing transport tests). `timeout=None` still leaves the deadline in place.
- `client.stream()` goes through `send` and stores the deadline.
- Mutations caught by tests: `trust_env` not forced, refusal loop disabled, redirect default, timeout default,
  header setter merge, stream extension, resolver dropped, `verify` dropped.

## Unverified

Mutants were run against `tests/test_client.py` only. No real TLS or public-network request. Other Python or
httpx versions.
