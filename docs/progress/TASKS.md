# Progress — pinhttpx

## Handoff

- **Goal:** build pinhttpx milestone by milestone (MS0–MS11) from `docs/plans/IMPLEMENTATION_PLAN.md`.
  Google Antigravity writes code and tests; the coordinator briefs, verifies, reviews and merges.
- **Last verified state:** MS1 merged and pushed (`97b17b5`): ruff, format, mypy --strict and 58 tests are green.
- **Next action:** MS2 review fix-up on branch `t3/ms2-ip-classification` (findings in `docs/progress/reviews/ms2-ip.md`), then verify, merge, push; then MS3.
- **Blockers:** none. HOLD lifted by the user on 2026-12-16; pushing `main` after each verified milestone is pre-approved. No CI until MS10.
- **Rules:** never push the local `prototype` branch (reference only). No publishing to package indexes.

## Task board

| Milestone | State | Notes |
|---|---|---|
| MS0 Tooling and skeleton | done | ruff format excludes README.md and docs/** until T9.2; add `examples` to mypy files in T9.1 |
| MS1 Errors | done | QA review `docs/progress/reviews/ms1-errors.md`; S1 pickling + N1 fixed in `2b85b7c` |
| MS2 IP classification | in review | QA `docs/progress/reviews/ms2-ip.md`: no default-policy bypass; fix-up for S1–S3, N1–N5 sent (S1 → TypeError, S3 → add RFC 8215 /56 and /64 readings to ARCH §4.3) |
| MS3 Hosts and policy | todo | |
| MS4 Deadline and resolution | todo | |
| MS5 Network backend | todo | |
| MS6 Transport | todo | |
| MS7 Clients | todo | |
| MS8 End-to-end security suites | todo | coverage gate 90% from here |
| MS9 Docs and examples | todo | |
| MS10 CI | todo | |
| MS11 Release build (no publishing) | todo | |

## Carried follow-ups (from reviews)

- MS6 transport: attach `.request` to any `SSRFError` raised without one at the transport boundary (ARCHITECTURE §7). Source: MS1 review.
- MS3 hosts: normalise hosts with IDNA/UTS46 (fullwidth digits such as `１２７.０.０.１`) **before** `parse_ip_literal`; Python's getaddrinfo resolves them to 127.0.0.1. Source: MS2 review S4.
- MS9 docs: document that `TotalTimeoutError` is an `httpx.TimeoutException` (timeout-retry loops will retry it) and warn not to echo `str(BlockedAddressError)` (contains resolved IP). Source: MS1 review.
