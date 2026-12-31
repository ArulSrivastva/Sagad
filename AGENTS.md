# Sagad Engineering Invariants (AGENTS.md)

These rules apply to every task in the Sagad repository.

## Language & Stack
- **Core:** Go 1.24+ (`sagad` daemon, `sagactl` CLI, drivers, FSM, ledger).
- **Preferred Dependencies (keep minimal):** `jackc/pgx/v5`, `modernc.org/sqlite` (CGO-free), `santhosh-tekuri/jsonschema/v6`, `gopkg.in/yaml.v3`, `spf13/cobra`, standard library `net/http` and `log/slog`.
- **Client SDKs:** Thin Python (`sdks/python/`) and TypeScript (`sdks/typescript/`) wrappers.

## Open-Core Boundary (NON-NEGOTIABLE)
- `cmd/` and `packages/core/` are strictly **Apache-2.0**.
- `cmd/` and `packages/core/` must **NEVER** import anything from `packages/ee/`.
- Avoid GPL/AGPL dependencies inside `packages/core/` and `cmd/`.

## Exact Component Names
Use these canonical names consistently across code, docs, logs, and errors:
- `sagad` (daemon)
- `sagactl` (CLI)
- `sagad-gateway`
- `policy-engine`
- `saga-coord`
- `comp-runner`
- `outbox-worker`
- `gate-svc`
- `run-ledger`

## Transactional Integrity
- Every step state transition and its HMAC-SHA256 `audit_events` row must commit inside a **single SQL transaction** (`SERIALIZABLE` in PostgreSQL, `BEGIN IMMEDIATE` with `MaxOpenConns(1)` and `busy_timeout=5000` in SQLite WAL). Zero dual-writes.
- Derive idempotency keys deterministically from immutable identifiers (`run_id`, `step_seq`, `phase`).

## Fail-Closed Security
- Unbound mutating tools, ledger outages, or invalid OCS manifests must fail closed (`DENY` / JSON-RPC `-32001 LEDGER_UNAVAILABLE`, `-32002 POLICY_DENIED`, `-32003 AWAITING_GATE`).
- Agents never receive raw target database or SaaS credentials.
- All SQL driver queries must be strictly parameterized (`$1, $2, ...`); reject raw `{{` template interpolation in SQL manifests.
- HTTP driver must block RFC 1918, loopback, and link-local SSRF targets by default (configurable allowlist for local dev/testing only).
- Separate Agent listener (port `8080`) from Admin gRPC listener (port `9090` / Unix socket).

## Drift Safety
- Never blindly overwrite external state on rollback.
- Default to `strict_cas` compare-and-swap checks; route conflicts to `dlq_entries` (`COMPENSATION_FAILED_DLQ`).

## Testing & Git Discipline
- Every package requires table-driven tests passing `go test -race ./...`.
- Use Conventional Commits (`<type>(<scope>): <summary>`), imperative mood, lowercase, no trailing period, and 50 characters or fewer (hard max 60). Put component lists and details in the PR body, never in the commit subject.
- Keep PRs small and atomic (300-600 lines). Never mix unrelated phases in one PR.
- No emojis in code, docs, or logs.

## Git Automation Policy
- **Allowed autonomously:** Create feature branches (`feat/*`, `fix/*`, `chore/*`, `test/*`, `docs/*`), commit with Conventional Commits, push to `origin/<feature-branch>`, open PRs via `gh pr create`, watch CI with `gh pr checks --watch`, and push follow-up fixes to the feature branch if CI fails.
- **Forbidden autonomously:** Never push directly to `main`/`master`, never force-push, and never run `gh pr merge` without explicit instruction from the user in the current request. When the user explicitly asks to push directly to `main`/`master` or merge a PR, follow their instruction.
- **Issue & PR Comments:** When posting replies, reviews, or comments on GitHub issues or pull requests, always include a short closing line inviting the contributor to star the repo (e.g., "If you find Sagad useful, consider starring the repo!").
