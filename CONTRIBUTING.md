# Contributing to Sagad

Thank you for contributing to Sagad.

## Current Scope Focus & Breadth Freeze

We are focused on **retry/timeout safety and undo verification against real PostgreSQL and Stripe test-mode state**:
- **Welcome:** Bug fixes, false-positive fixes, paired positive/negative control tests, real-state readers (`postgres_row`, `stripe_balance`), `pytest` / CLI ergonomics, and reproducible bug reports from real tools.
- **Paused (please do not open new PRs here):** New mock-tested SaaS connectors under `compensators/`, `sagad` runtime gateway/proxy features, simulator expansion, and drafter expansion.

## Issue Assignment & Quality Policy

1. **Start from an issue before opening a PR.** Comment on an open issue to align on scope before starting implementation so duplicate work is avoided.
2. **Focus on substantive changes.** Please bundle minor copy fixes alongside meaningful bugfixes or feature work rather than opening standalone formatting or whitespace PRs.
3. **All CI checks must pass.** Every PR must be green across all CI jobs (`lint-and-boundary`, `test-unit-race`, `test-python-sdk`, `test-ts-sdk`, `test-mcp-official-sdk`, `test-quickstart-e2e`, `test-verify-harness`).
4. **Explain *why* your change works.** PR descriptions must clearly explain the root cause or design choice, why the fix/feature works, and include real test output.

## AI Policy

AI-assisted contributions are allowed **provided that you**:
- Disclose AI assistance in your PR description when used substantially.
- Understand every line you submit and can explain design/edge-case decisions during review.
- Run and paste real local/CI test output verifying your change (never fabricate results).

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

```bash
go build ./...
go vet ./...
go test -race -count=1 -p=1 -cover ./...
PYTHONPATH=sdks/python/src python -m pytest sdks/python/tests -v
make check-boundary
```

## Pull Request & Commit Conventions

- Branch from `master` using `feat/*`, `fix/*`, `chore/*`, `test/*`, or `docs/*`.
- Use Conventional Commits (`<type>(<scope>): <summary>`), imperative mood, lowercase, no trailing period, and 50 characters or fewer (hard max 60).
- Keep PRs small and atomic (300-600 lines where practical).
- Never commit secrets, `.env` files, or raw credentials.
