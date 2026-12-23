# Releasing pinhttpx

`pinhttpx` builds wheel and source distribution artifacts and attaches them to GitHub Releases via
[`.github/workflows/release.yml`](../.github/workflows/release.yml).

> **Scope:** Publishing to PyPI or any other package index is **out of scope**. Adding package-index
> publishing requires a new Architecture Decision Record (`docs/decisions/`) and explicit approval
> from the project owner.

## Release steps

1. **Run a dry run first (`workflow_dispatch`).**
   Trigger the **Release** workflow manually from GitHub Actions (`workflow_dispatch`) on the target
   branch before tagging. Confirm that `lint`, the `test` matrix, `uv build`, `twine check --strict`,
   and the wheel smoke install pass, and inspect the uploaded `dist` workflow artifact (`.whl` and
   `.tar.gz`). No GitHub Release is created during `workflow_dispatch`.
2. **Bump the version.**
   Update `[project].version` in `pyproject.toml` to a valid PEP 440 version, refresh `uv.lock`
   (`uv lock`), and run the full local acceptance check:
   ```bash
   uv run ruff check . && uv run ruff format --check . && uv run mypy --strict && uv run pytest
   ```
3. **Update `CHANGELOG.md`.**
   Move the changes under `[Unreleased]` into a dated section matching the new version (for example,
   `## [0.1.0] - YYYY-MM-DD`) following Keep a Changelog format, and commit the release prep on `main`.
4. **Create and push the `v*` tag.**
   The tag must match `v<project.version>` exactly (checked by the `build` job):
   ```bash
   git tag -a "v<version>" -m "Release v<version>"
   git push origin "v<version>"
   ```
   PEP 440 pre-release and dev tags (for example `v0.1.0rc1`, `v0.1.0.dev0`) are marked as prereleases on GitHub.
5. **Check the GitHub Release assets.**
   Wait for the **Release** workflow to finish, then verify the GitHub Release contains both
   `pinhttpx-<version>-py3-none-any.whl` and `pinhttpx-<version>.tar.gz` and that the generated
   release notes look right.
