# Sagad Architecture

Sagad separates the **Control Plane** (policy evaluation, human commit gates, CLI inspection, audit verification) from the **Execution Plane** (MCP/gRPC ingress, saga state machine, sandboxed compensator runner, delayed outbox dispatcher). All durable state lives inside a single transactional store (`run-ledger`) so execution state transitions and tamper-evident audit rows commit atomically with zero dual-writes.

## System Topology

```mermaid
flowchart TB
    MCPClient["MCP Client / Agent Runtime\n(MCP 2026-07-28 Streamable HTTP)"]
    SDKClient["Application Agent\n(sagad-py SDK)"]
    CLI["sagactl CLI\n(Admin gRPC)"]

    subgraph Daemon["sagad daemon"]
        Gateway["sagad-gateway\n(:8080 MCP HTTP | :9090 Admin gRPC)"]
        Policy["policy-engine\n(Deterministic YAML/OCS Evaluator)"]
        Coord["saga-coord\n(15-State FSM)"]
        Runner["comp-runner\n(SSRF-Hardened HTTP & Parameterized PG)"]
        Outbox["outbox-worker\n(Delayed Recall Poller)"]
        Gate["gate-svc\n(Durable Pauses + HMAC Webhooks)"]
    end

    Ledger[("run-ledger\nPostgreSQL 16+ / SQLite WAL")]

    MCPClient -->|"POST /mcp (Bearer Agent Token)"| Gateway
    SDKClient -->|"POST /mcp (Bearer Agent Token)"| Gateway
    CLI -->|"gRPC JSON (Bearer Operator Token)"| Gateway
    Gateway --> Policy
    Gateway --> Coord
    Coord <-->|"Single SQL Tx"| Ledger
    Coord --> Runner
    Coord --> Outbox
    Coord --> Gate
    Outbox <-->|"SKIP LOCKED / BEGIN IMMEDIATE"| Ledger
    Outbox --> Runner
```

## Step Finite-State Machine

Every step moves strictly along the deterministic 15-state transition table implemented in `packages/core/saga`:

- **Non-terminal states:** `PENDING`, `PRE_SNAPSHOT`, `AWAITING_GATE`, `OUTBOX_HELD`, `EXECUTING`, `UNKNOWN`, `COMMITTED`, `FAILED`, `COMPENSATING`.
- **Terminal states:** `DENIED`, `REJECTED`, `CANCELLED_IN_OUTBOX`, `COMPENSATED`, `COMPENSATION_SKIPPED`, `COMPENSATION_FAILED_DLQ`.

## Transactional & Audit Integrity

- Every step state transition and its HMAC-SHA256 `audit_events` record commit in one SQL transaction (`SERIALIZABLE` in PostgreSQL, `BEGIN IMMEDIATE` with `MaxOpenConns(1)` and `busy_timeout=5000` in SQLite WAL).
- Timestamps hashed in `audit.CanonicalHash` are truncated to UTC microseconds so SQLite WAL and PostgreSQL 16 produce bit-identical hashes across readbacks.
- Foreign keys on `audit_events` and `dlq_entries` use `ON DELETE RESTRICT`.
- Idempotency keys are derived deterministically from `(run_id, step_seq, phase)`:
  - Forward: `sagad_fwd_<sha256[:32]>`
  - Compensate: `sagad_cmp_<sha256[:32]>`

## Drift Safety & Dead-Letter Escalation

During `RollbackRun`, `saga-coord` walks steps in strict reverse `step_seq` order (`N` down to `1`):

- `OUTBOX_HELD` entries are atomically cancelled before dispatch (`CANCELLED_IN_OUTBOX`).
- `COMMITTED` reversible steps run `strict_cas` drift checks before compensating. On mismatch, external state is never overwritten; a `dlq_entries` row is persisted with expected vs. observed state and the step transitions to `COMPENSATION_FAILED_DLQ`.
- `COMMITTED` irreversible steps transition to `COMPENSATION_SKIPPED` with an `UNREVERSIBLE_EXPOSURE` warning, causing `sagactl rollback` to exit with code `2`.

## Fail-Closed Security Model

- Unbound mutating tools, ledger outages, and invalid policy/OCS files fail closed (`-32001 LEDGER_UNAVAILABLE`, `-32002 POLICY_DENIED`, `-32003 AWAITING_GATE`, `-32020 HeaderMismatch`).
- Separate bearer tokens protect the Agent HTTP listener (`:8080`) and Admin gRPC listener (`:9090` / Unix socket); startup fails if both tokens are identical or missing (unless `--dev-insecure-no-auth` is explicitly passed).
- Outbound HTTP requests block loopback, RFC 1918, link-local, CGNAT, multicast, and unspecified IPs inside `net.Dialer.Control` unless `--allow-private-network` is enabled for local development/testing.

## Drift Detection Guarantee Boundaries (`strict_cas`)

- **PostgreSQL (`driver: postgres`):** Compensation executes inside an atomic SQL `UPDATE ... WHERE` statement checking the expected pre/post state, guaranteeing zero TOCTOU race window.
- **HTTP APIs (`driver: http`):** Because third-party SaaS APIs such as Stripe Balance Transactions do not expose conditional write headers (`If-Match`) on all mutating endpoints, `strict_cas` performs a read-then-write lookup (paginated list verification keyed by `metadata.sagad_forward_key` / `metadata.sagad_compensate_key`). This eliminates false drift from unrelated concurrent balance changes and blocks double-reversal, but carries a narrow read-then-write TOCTOU window inherent to non-CAS HTTP APIs.
