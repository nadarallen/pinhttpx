# Progress — pinhttpx

## Handoff

- **Goal:** build pinhttpx milestone by milestone (MS0–MS11) from `docs/plans/IMPLEMENTATION_PLAN.md`.
  Google Antigravity writes code and tests; the coordinator briefs, verifies, reviews and merges.
- **Last verified state:** MS6 merged and pushed (`32de6da` + review/docs): ruff, format, mypy --strict and 720 tests are green. MS5 review fixes landed with it.
- **Next action:** MS7 (clients). First commit of the MS7 brief: MS6 review fix-up (m1 doc/test, m2 tests a-c, n1 requirement IDs, n3 read-only `policy` property; n2/n4 optional) from `docs/progress/reviews/ms6-transport.md`. SafeClient / `safe_client_kwargs` must send `Accept-Encoding: identity` (FR-20), refuse `proxy=` and `mounts=` (FR-14). Then MS8 onward.
- **Blockers:** HOLD (quota): Antigravity five-hour limit at 2%, resets 2026-12-17 11:19 UTC; weekly pool at 8% (resets 2026-12-22 06:19 UTC, shared by 5 projects). Check `agy usage` before delegating; stop under 10% five-hour. Pushing `main` after each verified milestone is pre-approved. No CI until MS10. Antigravity briefs now read the ponytail SKILL.md successfully.
- **Rules:** never push the local `prototype` branch (reference only). No publishing to package indexes.

## Task board

| Milestone | State | Notes |
|---|---|---|
| MS0 Tooling and skeleton | done | ruff format excludes README.md and docs/** until T9.2; add `examples` to mypy files in T9.1 |
| MS1 Errors | done | QA review `docs/progress/reviews/ms1-errors.md`; S1 pickling + N1 fixed in `2b85b7c` |
| MS2 IP classification | done | QA `docs/progress/reviews/ms2-ip.md`: no default-policy bypass; S1–S3, N1–N5 fixed in `6ed35e2` |
| MS3 Hosts and policy | done | QA `docs/progress/reviews/ms3-hosts-policy.md`; M1, m1, m2, n1, n2 fixed in `6f745bf` (n3 kept per ARCH §4.1) |
| MS4 Deadline and resolution | done | `resolve_bounded` worker threads run on after a timeout (8-worker pool); accepted, note in MS9 docs |
| MS5 Network backend | done | QA `docs/progress/reviews/ms5-backend.md`: no bypass; m1 (start_tls leaks the raw socket after expiry), m2/m3 test gaps, n1 reason text are fixed as the first commit of MS6 |
| MS6 Transport | done | QA `docs/progress/reviews/ms6-transport.md`: no SSRF bypass, minor fixes carried to MS7 |
| MS7 Clients | todo | |
| MS8 End-to-end security suites | todo | coverage gate 90% from here |
| MS9 Docs and examples | todo | |
| MS10 CI | todo | |
| MS11 Release build (no publishing) | todo | |

## Carried follow-ups (from reviews)

- MS6 transport: attach `.request` to any `SSRFError` raised without one at the transport boundary (ARCHITECTURE §7). Source: MS1 review.
- MS3 hosts: normalise hosts with IDNA/UTS46 (fullwidth digits such as `１２７.０.０.１`) **before** `parse_ip_literal`; Python's getaddrinfo resolves them to 127.0.0.1. Source: MS2 review S4.
- MS9 docs: document that `TotalTimeoutError` is an `httpx.TimeoutException` (timeout-retry loops will retry it) and warn not to echo `str(BlockedAddressError)` (contains resolved IP). Source: MS1 review.
- MS5 backend: run `host` through `normalize_host` before `parse_ip_literal` in `connect_tcp`, so direct callers with non-ASCII numeric hosts never reach DNS. Source: MS3 report.
- MS9 docs: plain `httpx.Client` with `proxy=`/`mounts=` bypasses SafeTransport; a caller-supplied `Host` header is forwarded unchecked; `reject_content_encoding=False` caps wire bytes, not decoded size; a reused `httpx.Request` keeps its deadline. Source: MS6 review.
