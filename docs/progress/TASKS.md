# Progress — pinhttpx

## Handoff

- **Goal:** build pinhttpx milestone by milestone (MS0–MS11) from `docs/plans/IMPLEMENTATION_PLAN.md`.
  Google Antigravity writes code and tests; the coordinator briefs, verifies, reviews and merges.
- **Last verified state:** MS2 merged and pushed (`6ed35e2`): ruff, format, mypy --strict and 282 tests are green.
- **Next action:** MS3 fix-up on branch `t3/ms3-hosts-policy` (local, unmerged, rebased on `main`; 360 tests green): M1, m1, m2 and the proposed tests from `docs/progress/reviews/ms3-hosts-policy.md`. Coordinator decision for M1: canonicalise IP literals in `normalize_host` (unwrap IPv4-mapped; a literal that fails to parse is denied) and amend ARCHITECTURE §4.1. Then verify, merge, push, remove the branch; then MS4.
- **Blockers:** HOLD: Antigravity five-hour limit at 5%, resets 2026-12-16 13:14 UTC (18:44 IST). Weekly pool 42% (shared by 5 projects). Check `agy usage` before delegating. Pushing `main` after each verified milestone is pre-approved. No CI until MS10.
- **Rules:** never push the local `prototype` branch (reference only). No publishing to package indexes.

## Task board

| Milestone | State | Notes |
|---|---|---|
| MS0 Tooling and skeleton | done | ruff format excludes README.md and docs/** until T9.2; add `examples` to mypy files in T9.1 |
| MS1 Errors | done | QA review `docs/progress/reviews/ms1-errors.md`; S1 pickling + N1 fixed in `2b85b7c` |
| MS2 IP classification | done | QA `docs/progress/reviews/ms2-ip.md`: no default-policy bypass; S1–S3, N1–N5 fixed in `6ed35e2` |
| MS3 Hosts and policy | fix-up pending | on `t3/ms3-hosts-policy`; QA `docs/progress/reviews/ms3-hosts-policy.md`: approve with fixes |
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
- MS5 backend: run `host` through `normalize_host` before `parse_ip_literal` in `connect_tcp`, so direct callers with non-ASCII numeric hosts never reach DNS. Source: MS3 report.
