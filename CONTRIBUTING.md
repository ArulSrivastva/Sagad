# Contributing to Sagad

Thank you for contributing to Sagad.

## Issue Assignment & Quality Policy (Strictly Enforced)

1. **Start from an issue before opening a PR.** Comment on an open issue to align on scope before starting implementation so duplicate work is avoided.
2. **Focus on substantive changes.** Please bundle minor copy fixes alongside meaningful bugfixes or feature work rather than opening standalone formatting or whitespace PRs; maintainers will politely close low-signal drive-by PRs.
3. **All 5 CI checks must pass.** Every PR must be green across `lint-and-boundary`, `test-unit-race`, `test-python-sdk`, `test-quickstart-e2e`, and `test-verify-harness`.
4. **Explain *why* your change works.** PR descriptions must clearly explain the root cause or design choice, why the fix/feature works, and include real test output.

## Issue Difficulty Tiers

- **`level-1` (Easy / Base Camp):** Small CLI/output flags, framework integration recipes, docs/demo assets.
- **`level-2` (Medium / Ascent):** New OCS connectors with strict wire-shape mock tests, transport adapters (`stdio` MCP).
- **`level-3` (Hard / Summit):** Cross-system fault injection, SDKs (`sdks/typescript`), human-in-the-loop Decision Cards.

## Prerequisites

- Go 1.26+ (Docker / Linux CI recommended for `-race` verification)
- Python 3.10+ (for `sdks/python` tests)
- Node 22.18+ (for `sdks/typescript` tests)
- Optional: Docker (for running PostgreSQL 16 integration tests locally; CI runs them automatically)

## Open-Core Boundary

- `cmd/` and `packages/core/` are strictly **Apache-2.0**.
- `cmd/` and `packages/core/` must **never** import from `packages/ee/`.
- Avoid GPL/AGPL dependencies inside `packages/core/` and `cmd/`.

## Local Verification

Before opening a pull request, run:

```bash
go build ./...
go vet ./...
go test -race -count=1 -p=1 -cover ./...
go test -race -count=1 -v ./tests/chaos/...
PYTHONPATH=sdks/python/src python -m unittest discover -s sdks/python/tests -v
(cd sdks/typescript && npm install && npm test)
make check-boundary
make audit   # Linux/macOS (requires deadcode, govulncheck, golangci-lint)
```

## Pull Request & Commit Conventions

- Branch from `master` using `feat/*`, `fix/*`, `chore/*`, `test/*`, or `docs/*`.
- Use Conventional Commits (`<type>(<scope>): <summary>`), imperative mood, lowercase, no trailing period, and 50 characters or fewer (hard max 60). Put details in the PR description.
- Keep PRs small and atomic (300-600 lines where practical).
- Add table-driven tests for new behavior and validate any new OCS manifests with `sagactl validate`.
- Never commit secrets, `.env` files, or raw credentials.
