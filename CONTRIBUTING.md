# Contributing to Sagad

Thank you for contributing to Sagad.

## Prerequisites

- Go 1.26+
- Python 3.10+ (for `sdks/python` tests)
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
```

Verify the open-core boundary:

```bash
make check-boundary
```

## Pull Request & Commit Conventions

- Branch from `master` using `feat/*`, `fix/*`, `chore/*`, `test/*`, or `docs/*`.
- Use Conventional Commits (`<type>(<scope>): <summary>`), imperative mood, lowercase, no trailing period, and 50 characters or fewer (hard max 60). Put details in the PR description.
- Keep PRs small and atomic (300-600 lines where practical).
- Add table-driven tests for new behavior and validate any new OCS manifests with `sagactl validate`.
- Never commit secrets, `.env` files, or raw credentials.
