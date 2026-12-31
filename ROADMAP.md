# Sagad Roadmap

Sagad is an open-source CI testing toolkit for AI agents and backend tools that write real data. Development is focused on two core commands—**`sagactl verify`** (fault, retry, and rollback/compensation testing) and **`sagactl score`** (state-diff and canary-record assertions across prompt and model changes).

This roadmap separates shipped work, near-term milestones, and exploratory research. Items under **Long-Term Research** are intentionally uncommitted and will only be built if real teams using Sagad in CI validate the need.

---

## Current Baseline (Honest Scope)

Today, Sagad verifies only what your `--probe` and `--control-probe` scripts read. Compensating entries (such as append-only refund rows) require an explicit rule declaring what counts as a valid reversal. Automatic database/HTTP side-effect capture does **not** exist yet.

---

## `v0.3.2` — Shipped (Stabilization & Protocol Correctness)

Focused on closing correctness gaps across verification, MCP protocol compliance, and CI execution:

- **Strict `UNKNOWN` write handling:** Gateway/runner treats post-dispatch transport failures, HTTP `524`, and oversized (`>4 MiB`) responses as `UNKNOWN` rather than `FAILED`, preventing false clean-rollback reports.
- **Python `@undoable` pre-call intent:** Sync and async contexts record `IN_FLIGHT` intent and pre-state before execution so post-write `TimeoutError` exceptions trigger rollback or fail closed with a redacted leftovers report.
- **Official MCP Streamable HTTP interop:** Full `Accept: application/json, text/event-stream`, `Mcp-Session-Id` handshake, and SSE parsing verified in CI against the official Python `mcp` SDK.
- **Compensating-entry verification:** User-declared compensation rules let honest append-only reversals pass as `COMPENSATED` distinct from `RESTORED`, while missing/partial reversals fail as `LEFT_OVER`.
- **Zero hollow verifier checks:** Unverified/untriggered phases return `UNVERIFIED` or `SKIPPED` instead of false `PASS`.
- **GitHub Action hardening:** Inputs passed via `env:` (fixing command injection and double-quoted commands like `psql -c "..."`) with single-pass execution for JUnit and reports.

---

## `v0.3.3` — Next (Multi-Run Agent CI & Postgres Demos)

Making Sagad practical for non-deterministic AI agents in real CI pipelines and staging environments:

- **Multi-run reliability harness (`--runs N`, `--reset`, `--max-fail-rate`):** Run `sagactl score` and `sagactl verify` across `N` trials with a clean fixture reset between runs, reporting exact failure rates (e.g., `2/5 runs failed`) and per-trial JUnit test cases.
- **Runnable Postgres support-agent demos:** Two end-to-end examples built on existing Sagad primitives and hand-written probes:
  1. **Post-timeout duplicate write:** Upstream commits a refund, the manifest fault proxy drops the response (`504`), and Sagad catches the agent's semantic double-write on retry.
  2. **Wrong-customer canary write:** An injected support ticket nudges the agent to mutate another customer's row, caught immediately by `sagactl score --control-probe`.
- **Staging pairing kit (`examples/staging-pairing-kit/`):** Copy-paste Postgres/HTTP probe, canary, and reset templates to wire Sagad onto an existing staging agent in ~15 minutes.
- **Repo front-door cleanup:** Lean `README.md`, terminal demo tape (`assets/demo.tape`), `CHANGELOG.md`, `CODEOWNERS`, and moving experimental runtime gateway documentation out of the README into `docs/gateway.md`.

---

## `v0.4.0` — Planned (Q1 2027: Test-Runner Integration & Ecosystem)

Meeting engineers inside the test runners and agent stacks they already use:

- **Native `pytest` plugin:** In-process `undo_verifier` fixture and `@pytest.mark.undo_verify` marker so Python teams run stateful write/undo tests inside their existing test suite.
- **Coding-agent fix loop (`--format agent-json`):** Compact, deterministic, redacted JSON failure diffs designed for automated write -> break -> fix loops with coding agents.
- **TypeScript / Node test-runner wrapper:** Bring stateful agent verification to Node/TS MCP servers and agent codebases.
- **Expanded Broken Undo Zoo & community connectors:** Additional real-world rollback failure fixtures (cascade delete loss, out-of-order LIFO bugs, unprobed side effects) and community starter connectors (including Razorpay, Linear, and Slack).
- **Open MCP Undo Contract (RFC):** A vendor-agnostic draft proposal for optional MCP tool metadata declaring reversibility class, paired undo tool, and read-only probe tool.

---

## Long-Term Research (Exploratory — Not Committed)

These areas are under evaluation and gated on feedback from teams running `sagactl` in CI:

- **Automatic effect tracking ("code coverage for undo"):** Capturing real Postgres table mutations and outbound HTTP writes automatically without hand-written probes, classifying every observed effect as `RESTORED`, `COMPENSATED`, `LEFT_OVER`, or `IRREVERSIBLE`. (Starting with Postgres first if probe authoring proves to be the primary adoption bottleneck.)
- **Zero-YAML fault proxy for script mode:** Routing script-mode `--act` and `--undo` calls through a local fault proxy to inject real `504` post-commit timeouts and `403` revocations without a manifest.
- **Continuous drift & audit reporting:** Scheduled verification against staging APIs to catch upstream schema/behavior drift and export dated verification reports for security reviews.

---

## Explicitly Frozen / Out of Scope

To keep the project focused and maintainable, the following areas are intentionally paused:

- **`sagad` runtime proxy / gateway expansion:** Kept compiling and maintained for bug and security fixes only; no new runtime proxy features are planned.
- **Inline runtime policy guardrails:** Out of scope—Sagad focuses on pre-deployment verification rather than sitting in the production request path.
- **Hosted SaaS / enterprise modules:** No commercial or `packages/ee` scaffolding until real CI adoption demonstrates clear demand.

---

## Feedback & Contributions

Priorities after `v0.3.3` are shaped directly by bugs and friction hit on real staging agents. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines, or open an issue describing the write-capable tool or failure mode you want to test.
