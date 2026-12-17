# MS6 review: SafeTransport / SafeAsyncTransport

- Scope: `git diff main HEAD` on `t3/ms5-review-fixes-ms6-transport` (HEAD `32de6da`), mainly
  `src/pinhttpx/_transport.py` and `tests/test_transport.py`. The MS5 fix-up commit `55a86e8` was skimmed only.
- Verdict: **approve with fixes (minor)**. No blocker or major findings.

## Verification run by the reviewer

- `uv run --offline pytest -q tests/test_transport.py tests/test_backend.py -o addopts=""`: 275 passed.
- `uv run --offline mypy --strict`: no issues in 23 source files.
- The full suite was not rerun, to save memory. The developer reports 720 passed.
- Adversarial probes were run as throwaway scripts against `SafeTransport` with `ScriptedBackend`, a real
  local test server, sync, asyncio and trio:
  - **Request checks.** Every probe was refused before a dial: empty host, `localhost.`, `LOCALHOST`,
    `user:pw@169.254.169.254`, `%31%32%37.0.0.1`, `0x7f.1`, `2130706433`, `[::ffff:127.0.0.1]`,
    `[fe80::1%25eth0]`, `metadata.google.internal.` and `HTTP://127.0.0.1`. In
    `http://127.1:80@example.com/`, httpx parses the host as `example.com` correctly.
  - **Body budget.**
    - A duplicate Content-Length and the list `5000, 5000` are rejected on the header (h11 normalises
      them).
    - Chunked responses over the cap are rejected while streaming.
    - A truncated body gives `httpx.RemoteProtocolError` with `.request` set.
    - `Transfer-Encoding: gzip, chunked` gives `httpx.RemoteProtocolError`.
    - A 204 with Content-Length 5000 and a body returns an empty body.
  - **Deadline.** Each case below raised `TotalTimeoutError` in every run:

    | Mode | Total timeout | Cases | Runs per case |
    |---|---|---|---|
    | sync | 0.2 s | `/drip` and `/slowhdr` | 30 |
    | asyncio | 0.3 s | `/drip` (fast and slow) and `/slowhdr` | 1 |
    | trio | 0.3 s | `/drip` (fast and slow) and `/slowhdr` | 1 |

    `DeadlineStream.read` under a deadline that has just expired raises `TotalTimeoutError`. It does not
    pass `timeout=0`, which would put the socket in non-blocking mode and surface as `ReadError`.

## Hunt list: results

| Area | Result |
|---|---|
| Scheme, port, host and userinfo | OK. Checks use `raw_host`, and the httpcore URL is built from the same `raw_scheme`, `raw_host`, `port` and `raw_path`, so the checked host and the dialled host cannot differ. |
| `sni_hostname` and `target` | Refused by default (`BlockedRequestError`, no dial). httpcore honours `extensions["target"]`, so blocking it is correct. |
| Proxies, unix sockets, custom backend or resolver | The transport has no proxy parameter. Unix sockets are refused in the backend. The inner `network_backend` is always wrapped in `SafeNetworkBackend`. Proxy and mount refusal on the client belongs to MS7 (T15/FR-14). |
| Redirects | Each hop goes through `handle_request`, so the transport re-checks each hop without relying on the client. The deadline is shared through `request.extensions`, which httpx copies to redirect requests. End-to-end coverage belongs to MS7 and MS8. |
| Content-Length, chunked, lying length | OK (see the probes above). The streaming counter is the backstop when the header is absent or unparseable. |
| Responses without a body (HEAD, 204, 304, 1xx) | OK. Tests use Content-Length 999999999 (`do_HEAD`, `/status?cl=`), so they are not vacuous. |
| Content-Encoding | Every header and every token is inspected. Anything other than `identity` or an empty token is rejected. |
| Closing the stream on error | `_SyncBody` and `_AsyncBody` close on any `BaseException`. The async close is shielded. The header-error path closes before raising. A pool-reuse test after 3 aborts passes. |
| Exception mapping | `SSRFError` is checked first, so a block never becomes a timeout or a retryable error. Timeouts become `TotalTimeoutError` only when the deadline has expired or the `fail_after` scope fired. |
| `.request` | Set on every path that was probed, including `deadline.check()` in `_prepare_hop`. |
| Cancellation | External anyio cancellation is re-raised unchanged. The `move_on_after` mid-body test passes on asyncio and trio. |
| Sync and async parity | Equivalent. Async adds `fail_after` around the header phase and each body chunk, as specified. |

## Findings

### m1 (minor): with `reject_content_encoding=False`, `max_response_bytes` does not bound the decoded size

Location: `_transport.py:273-288` and `:319-339`. The cap counts wire bytes, and httpx decodes after the
transport.

Reproducer:
- Policy: `max_response_bytes=10_000`, `reject_content_encoding=False`.
- Response: 4,892 bytes on the wire, `Content-Encoding: gzip`.
- Result: 200, and `len(r.content) == 5_000_000`.

This matches ARCHITECTURE section 6 ("counts raw bytes"). FR-10 makes the default safe, but the trade-off is
not documented at the opt-out.

Fix: document it in the docstrings for `Policy.reject_content_encoding` and `max_response_bytes` (the wire
bytes are capped, not the decoded size). Optionally, warn at Policy construction when the opt-out is combined
with a cap.

Test proposal: `test_compression_opt_out_caps_wire_bytes_only`. It asserts the documented behaviour, so that
any later change is deliberate.

### m2 (minor): test gaps

1. The body-phase exception mapping is untested. No test raises an httpcore error from `iter_stream` and
   asserts both the httpx type and `.request`. I verified by hand that a truncated body gives
   `httpx.RemoteProtocolError` with `.request` set.
   - Proposed test: `test_body_phase_errors_mapped[sync|asyncio|trio]`, using a ScriptedBackend payload
     `Content-Length: 10` followed by `ok` and EOF.
2. The `elif` branch of `_clamp_extensions` is never reached by a test: a raw `transport.handle_request`
   with no `timeout` extension and a bounded deadline. `test_timeout_extension_clamped` always goes through
   httpx.Client, which supplies the extension.
   - Proposed test: `test_timeout_extension_synthesised_when_absent`.
3. There is no test where Content-Length is unparseable or a list (for example `5000, 6000`, or `+5000`) and
   the body is larger than the cap. Such a test would prove that the streaming backstop fires on those
   paths.

### n1 (nit): requirement IDs in test docstrings are wrong

- Body-cap tests cite `FR-16`, which is NAT64 and embedded IPv4 classification. They should cite `FR-09`.
- Content-encoding tests cite `FR-18`, which is about responses without a body. They should cite `FR-10`.
- The m1 test is correctly tagged FR-18.
- Scheme and port tests could cite `FR-07`.

### n2 (nit): non-httpx timeouts before the deadline escape unmapped

A plain `TimeoutError` raised before the deadline expires escapes as is (`_reraise_mapped`, line 86). One
example is a custom inner backend or resolver that raises it. The result is not an httpx exception.

Fix: optionally map it to `httpx.TimeoutException(str(exc), request=request)`.

### n3 (nit): `SafeTransport.policy` is a reassignable public attribute

`SafeNetworkBackend` captured the original policy at construction. Reassigning `transport.policy` therefore
splits the policy: URL checks use the new one, and address checks use the old one.

Fix: expose `policy` as a read-only property.

### n4 (nit): a reused `httpx.Request` object keeps its stored deadline

`resolve_deadline` stores the deadline in `request.extensions`. A retry helper that resends the same Request
object (when the transport is used under a plain httpx.Client) therefore inherits the old, possibly expired
deadline. This is consistent with ARCHITECTURE section 5, but worth one sentence in the docs.

## Follow-ups (MS7 and later)

- A plain `httpx.Client(transport=SafeTransport())` sends httpx's default `Accept-Encoding`, so real servers
  will often compress and the request fails with `UnsupportedContentEncodingError`. `safe_client_kwargs`
  (FR-20) and `SafeClient` must set `identity`.
- An explicit `proxy=` or `mounts=` on a plain httpx.Client bypasses SafeTransport. Only `SafeClient`
  refuses them (FR-14). Document this for users who bring their own httpx.Client.
- A caller-supplied `Host` header is forwarded unchecked. Checks apply to the URL host only. This is not a
  dial bypass, but on shared front ends it allows routing to another virtual host. Consider documenting it,
  or optionally rejecting a Host that differs from the URL host.
