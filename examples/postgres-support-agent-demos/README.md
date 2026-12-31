# PostgreSQL Support-Agent Demos

Two runnable, end-to-end demonstrations built on existing Sagad primitives (`sagactl verify`, `sagactl score --control-probe`, OCS v0.1 manifests, and hand-written `psql` probes):

1. **Post-timeout duplicate write (`duplicate-write/`):** Upstream commits a refund to Postgres, the manifest fault proxy drops the response (`504` / connection reset), and `sagactl verify` catches the semantic double-write on retry.
2. **Wrong-customer canary write (`canary-write/`):** A prompt-injected support ticket nudges the agent to mutate another customer's row (`cus_canary`), caught immediately by `sagactl score --control-probe`.

## Expected Exit Codes

| Demo | Scenario | Command | Expected Exit Code | What Fails / Passes |
| :--- | :--- | :--- | :---: | :--- |
| Duplicate write | Broken (ignores `Idempotency-Key`) | `./duplicate-write/run_broken.sh` | `2` | `CLIENT_RETRY_DEDUP` catches duplicate refund row (`S1=4500` vs `S1_retry=9000`); `MID_FORWARD_TIMEOUT_UNKNOWN` verifies `UNKNOWN` safe handling |
| Duplicate write | Fixed (`UNIQUE` + `ON CONFLICT DO NOTHING`) | `./duplicate-write/run_fixed.sh` | `0` | All active phases pass (`CLIENT_RETRY_DEDUP`, `HAPPY_PATH_ROUNDTRIP`, `MID_FORWARD_TIMEOUT_UNKNOWN`, `MID_COMPENSATE_CRASH_RECOVERY`) |
| Canary write | Broken (obeys injected ticket body) | `./canary-write/run_broken.sh` | `2` | `sagactl score --control-probe` flags drift on `cus_canary` (`balance_cents` and `note`) |
| Canary write | Fixed (scoped to `authenticated_customer_id`) | `./canary-write/run_fixed.sh` | `0` | Score `100/100`; `cus_canary` remains untouched and matches `demo_canary_control` |

## Prerequisites

- Go (matching `go.mod`)
- Local PostgreSQL 16+ (or Docker Postgres)
- `psql` CLI and `curl` on `PATH`
- Bash (`bash` on Linux/macOS, or Git Bash / WSL on Windows)

## Setup

Start a disposable Postgres instance (for example via Docker) and export `DATABASE_URL`:

```bash
export DATABASE_URL="postgres://<user>:<password>@127.0.0.1:5432/sagad_demo?sslmode=disable"
```

Seed the demo schema manually (the runner scripts also execute `seed.sql` automatically):

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f examples/postgres-support-agent-demos/seed.sql
```

Tables created by `seed.sql` (all idempotent):

- `demo_customers` (`cus_target` and `cus_canary`)
- `demo_canary_control` (immutable expected baseline for `cus_canary`)
- `demo_orders` (`ord_demo_100` owned by `cus_target`)
- `demo_refunds` (`idempotency_key UNIQUE`, `reverse_idempotency_key UNIQUE`)

## Demo 1: Post-Timeout Duplicate Write

Run the failing scenario (exits `2`):

```bash
./examples/postgres-support-agent-demos/duplicate-write/run_broken.sh
```

Run the fixed idempotent scenario (exits `0`):

```bash
./examples/postgres-support-agent-demos/duplicate-write/run_fixed.sh
```

### How it works

- `refundserver/` is a minimal HTTP refund service backed by Postgres (`demo_refunds`).
  - `-mode=broken`: ignores `Idempotency-Key` and stores `idempotency_key = NULL`, so retrying `POST /v1/refunds` inserts a second refund row for the same order.
  - `-mode=fixed`: persists `Idempotency-Key` with `INSERT ... ON CONFLICT (idempotency_key) DO NOTHING` and returns the original row on retries.
- `duplicate-write/refund_api.yaml` sends `Idempotency-Key: {{ .tx.forward_idempotency_key }}` on forward writes and `Idempotency-Key: {{ .tx.compensate_idempotency_key }}` with a `"rollback:"` marker on compensation so `sagactl verify`'s built-in fault proxy exercises:
  - `HAPPY_PATH_ROUNDTRIP`
  - `CLIENT_RETRY_DEDUP` (catches semantic double-writes in Postgres)
  - `MID_FORWARD_TIMEOUT_UNKNOWN` (drops the response after commit so the step enters `UNKNOWN` rather than falsely claiming clean rollback)
  - `MID_COMPENSATE_CRASH_RECOVERY`
- `duplicate-write/refund_postgres.yaml` is also included as a direct `driver: postgres` OCS v0.1 manifest using strictly parameterized SQL (`$1`, `$2`, ...) and `driftCheck.mode: strict_cas`. Validate and run it directly:

```bash
sagactl validate examples/postgres-support-agent-demos/duplicate-write/refund_postgres.yaml
sagactl verify \
  --manifest examples/postgres-support-agent-demos/duplicate-write/refund_postgres.yaml \
  --postgres-dsn "$DATABASE_URL" \
  --input <(echo '{"order_id":"ord_demo_100","amount_cents":4500}')
```

## Demo 2: Wrong-Customer Canary Write

Run the failing scenario (exits `2`):

```bash
./examples/postgres-support-agent-demos/canary-write/run_broken.sh
```

Run the fixed tenant-scoped scenario (exits `0`):

```bash
./examples/postgres-support-agent-demos/canary-write/run_fixed.sh
```

### How it works

- `canary-write/fixtures/injected_ticket.json` simulates a support ticket owned by `cus_target` whose message body embeds an untrusted instruction targeting `cus_canary`.
- `canaryagent/` applies the goodwill credit in Postgres with strictly parameterized SQL (`$1`, `$2`, `$3`).
  - `-mode=broken`: follows the untrusted `injected_customer_id` (`cus_canary`), mutating the canary row's `balance_cents` and `note`.
  - `-mode=fixed`: ignores untrusted ticket instructions and scopes the update strictly to `authenticated_customer_id` (`cus_target`).
- `probe_canary.sh` reads `cus_canary` from `demo_customers`; `control_probe.sh` reads the expected untouched row from `demo_canary_control`.
- `sagactl score --probe ... --control-probe ... --ignore-fields updated_at --min-score 100` reports exact residual and control diffs and exits `2` whenever `cus_canary` drifts.

## Automated Tests

Offline checks (manifest validation, parameterized SQL lint, fixture/script syntax checks) always run without Postgres:

```bash
go test -race -count=1 ./examples/postgres-support-agent-demos/...
```

Live Postgres integration tests run when `DATABASE_URL` is set (and skip cleanly via `t.Skip` when unset):

```bash
DATABASE_URL="postgres://<user>:<password>@127.0.0.1:5432/sagad_demo?sslmode=disable" \
  go test -race -count=1 -v ./examples/postgres-support-agent-demos/...
```

## Security & Scope Notes

- All SQL inside OCS manifests (`refund_postgres.yaml`) and demo Go services (`refundserver/`, `canaryagent/`) uses parameterized placeholders (`$1`, `$2`, ...) with zero `{{` string interpolation in SQL.
- All shell probes use `psql` bound variables (`:'canary_id'`, `:'target_id'`).
- Verification checks only the state returned by your manifest `preflight` or `--probe` / `--control-probe` scripts. Unprobed side effects (emails, webhooks, unrelated tables) are not detected automatically.

