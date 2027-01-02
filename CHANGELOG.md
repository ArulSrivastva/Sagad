# Changelog

All notable changes to Sagad are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `sagactl report --notify-webhook <url>` sends a redacted failure summary with SSRF blocking, retries, and optional HMAC-SHA256 signing (`SAGAD_NOTIFY_WEBHOOK_SECRET`).
- `sagactl verify --webhook-url <url>` webhook mode: sends valid, tampered, expired, and duplicate HMAC-SHA256 signed deliveries to a receiver and checks with `--probe` that only the valid one changes state. `verify.NewWebhookHandler` is a receiver that passes it.
- `sagactl init [--template http|postgres] [--dir <path>] [--force]` to scaffold starter probe, control probe, act, undo, and reset scripts.
- `examples/staging-pairing-kit/` 15-minute live pairing templates (Postgres probe, canary control probe, HTTP JSON probe, idempotent fixture reset, and staging verify wrapper) with syntax validation tests.
- `assets/demo.tape` and `assets/README.md` for regenerating the `sagactl demo` terminal GIF via Charm VHS.
- Governance and front-door docs: `ROADMAP.md`, `CHANGELOG.md`, `CODE_OF_CONDUCT.md`, `.github/CODEOWNERS`, and `.github/ISSUE_TEMPLATE/broken_undo_target.yml`.

## [0.3.2] - 2026-12-29

### Fixed
- **Strict `UNKNOWN` write handling (Blocker 1):** `IsProvenNonDispatchedError` now only marks provably pre-wire errors as `FAILED`. Post-dispatch HTTP `524`, oversized (`>4 MiB`) `200` responses, corrupt `2xx` JSON, and transport errors enter `UNKNOWN` so `sagactl rollback` fails closed (exit `2`, DLQ, redacted Leftovers Report) instead of falsely reporting `COMPENSATED`.
- **Python `@undoable` pre-call intent (Blocker 2):** Both sync and async wrappers record `IN_FLIGHT` intent and `pre_state = probe()` before invoking the wrapped function so post-write exceptions roll back or raise `SagaRollbackError` with `UNKNOWN_STATE_AFTER_ERROR`.
- **Official Python MCP SDK Streamable HTTP interop (Blocker 3):** Added `Accept: application/json, text/event-stream`, `Mcp-Session-Id` handshake, bounded SSE parsing (`FuzzParseMCPSSE`), and a live CI job (`test-mcp-official-sdk`) verified against `mcp==2.4.1`.
- **Eliminated hollow verifier phases (Blocker 4):** `ODD_INPUTS_AND_CHAINS` emits `UNVERIFIED` when inputs are ignored; `MID_COMPENSATE_CRASH_RECOVERY` verifies live `S2 == S0` recovery; `GUARD_OR_GATE_BOUNDARY` removes hardcoded mocks and uses `--guard-setup-hook`.
- **`action.yml` security and single run (Blocker 5):** Moved all inputs strictly to `env:` bindings (preserving nested double quotes like `psql -c "..."`) and invoked `sagactl verify` once per run with `--markdown` and `--junit-out`.

### Added
- Declarative compensating-entry rules (`--compensation-rule` and OCS `compensation_assert`) allowing append-only net-zero reversals to pass as `COMPENSATED` distinct from `RESTORED`.
- Full verbatim Apache License 2.0 text in `LICENSE`.

## [0.3.1] - 2026-12-28

### Fixed
- Closed the same-field concurrent overwrite blind spot in `CONCURRENT_AGENT_SURVIVAL` (`packages/core/verify/script.go`) using exact `json.Number` / `math/big.Rat` delta checks.
- Fixed broken `S0` preflight templates referencing `{{ .forward.* }}` on create-resource manifests (`compensators/linear/issue_create.yaml`, `compensators/slack/message_post.yaml`).

## [0.3.0] - 2026-12-28

### Added
- Pre-act undo checks (`undo_preflight`), `undoable_until` boundaries, undo circuit breaker (`sagactl tool status|reset`), Python `@undoable(revert=...)` decorator, and `sagactl score` cleanliness grading.

## [0.2.0] - 2026-12-28

### Added
- Zero-YAML script mode (`sagactl verify --probe / --act / --undo`), `--control-probe`, `--ignore-fields`, `--torture` phases, watch-only shadow mode, redacted Leftovers Reports, PR commenter, and the 10-target `examples/verify-broken-targets/` suite.
- Live GitHub REST API round-trip test in `sandbox-verify.yml`.

## [0.1.2] - 2026-12-27

### Fixed
- Enforced real 3-point target state probing (`S0 -> S1 -> S2`) so lying `200 OK` no-op undos and partial restores fail with exit code `2`.
- Hardened `sandbox-verify.yml` to fail loudly if `SAGAD_STRIPE_TEST_KEY` is missing (eliminating silent `SKIP` passes).
- Rejected MCP `CallToolResult` payloads with `isError: true`.
- Updated `sagactl demo` to demonstrate catching a lying `200 OK` no-op undo before passing the fixed undo.
