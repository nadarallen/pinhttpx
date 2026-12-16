# Progress — pinhttpx

## Handoff

- **Goal:** build pinhttpx milestone by milestone (MS0–MS11) from `docs/plans/IMPLEMENTATION_PLAN.md`.
  Google Antigravity writes code and tests; the coordinator briefs, verifies, reviews and merges.
- **Last verified state:** MS1 merged into local `main` (`2b85b7c`): ruff, format, mypy --strict and 58 tests are green. Not pushed yet (awaiting user approval).
- **Next action:** MS2 (IP classification) delegated to Antigravity; then a qa-reviewer pass.
- **Blockers:** none. Pushing `main` needs the user's approval (first push and then once per milestone).
- **Rules:** never push the local `prototype` branch (reference only). No publishing to package indexes.

## Task board

| Milestone | State | Notes |
|---|---|---|
| MS0 Tooling and skeleton | done (local) | ruff format excludes README.md and docs/** until T9.2; add `examples` to mypy files in T9.1 |
| MS1 Errors | done (local) | QA review `docs/progress/reviews/ms1-errors.md`; S1 pickling + N1 fixed in `2b85b7c` |
| MS2 IP classification | in progress | |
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
- MS9 docs: document that `TotalTimeoutError` is an `httpx.TimeoutException` (timeout-retry loops will retry it) and warn not to echo `str(BlockedAddressError)` (contains resolved IP). Source: MS1 review.
