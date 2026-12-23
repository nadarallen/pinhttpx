# AGENTS.md — instructions for coding agents

pinhttpx is an SSRF-safe transport and client library for httpx, sync and async. This file tells an
automated coding agent how to work in this repository.

## Read first, in this order

1. `docs/plans/IMPLEMENTATION_PLAN.md`: the ordered milestones and tasks, with the tests each one needs.
2. `docs/plans/LESSONS_FROM_PROTOTYPE.md`: mistakes from an earlier prototype that must not come back.
3. `docs/ARCHITECTURE.md`: the binding contract (signatures, precedence rules, deadline model).
4. `docs/THREAT_MODEL.md` and `docs/REQUIREMENTS.md`.
5. `docs/decisions/`: accepted architecture decisions.

If the plan and `ARCHITECTURE.md` disagree, `ARCHITECTURE.md` wins. Correct the plan in the same change and
say so in the commit message.

## How to work

- Work **milestone by milestone, task by task, in the order given**. Do not start a task before the tasks it
  depends on are done.
- **Write the unit tests with every change**, using the test names the plan gives. Security behaviour without
  a test counts as not implemented.
- Before marking any task done, run the acceptance command from the repo root and make sure it passes:

  ```bash
  uv run ruff check . && uv run ruff format --check . && uv run mypy --strict && uv run pytest
  ```

- When a task's definition of done holds, **tick its box in the checklist at the top of
  `docs/plans/IMPLEMENTATION_PLAN.md`** in the same commit.
- Keep commits small, one task per commit where practical, with messages such as
  `feat(_ip): T2.2 classify embedded IPv4`.
- If a task cannot be completed as specified, for example because a library behaves differently than the
  plan assumes, stop. Record the evidence in the plan under that task as a "Blocked:" note, and do not
  invent a workaround that weakens a security check.

## Rules

- **Never commit secrets** (tokens, keys, passwords, `.env` files). Credentials come from the environment
  only.
- **Never add personal data or absolute local paths** (home directories, usernames, machine-specific
  paths) to code, tests, docs or configuration. Use relative paths and temporary directories created by the
  test framework.
- Use only public APIs of httpx and httpcore. Never import `httpx._*` or `httpcore._*` (a test enforces this).
- Do not add runtime dependencies beyond those listed in `docs/ARCHITECTURE.md` section 8.
- Do not weaken a security default, remove a blocked range, or loosen a test to make it pass. If a test is
  wrong, fix it and explain why in the commit message.
- Tests must not touch the public internet. Use the local servers, fake resolvers and scripted backends from
  `tests/`.
- Do not add a workflow that publishes to PyPI or any other package index. Releases only build and attach
  artifacts.
- Documentation must not claim behaviour that no test proves. Until the plan's MS8 is complete, the README
  keeps its "planned" status line.

## Commands

| Purpose | Command |
|---|---|
| Install | `uv sync` |
| Lint | `uv run ruff check .` |
| Format check | `uv run ruff format --check .` |
| Types | `uv run mypy --strict` |
| Tests | `uv run pytest` |
| Coverage (from MS8) | `uv run pytest` (`--cov=pinhttpx` in `addopts`, `fail_under = 90`) |
| Build | `uv build` |
