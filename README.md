# Sagad

Transactional execution proxy, durable commit gate, and saga rollback engine for AI agents.

Sagad sits between MCP clients or application agents and mutating external systems (PostgreSQL, Stripe API v1, HTTP webhooks). Every mutating tool call is validated against an **Open Compensator Spec (`OCS v0.1`)** manifest, evaluated by a deterministic fail-closed `policy-engine`, recorded alongside an HMAC-SHA256 chained `audit_events` row inside a single SQL transaction (`run-ledger`), and routed according to its reversibility class: `read_only`, `reversible`, `delayed_recall`, or `irreversible`.

## License Model

- **Open-Core (`Apache-2.0`):** `cmd/`, `packages/core/`, `schemas/`, `compensators/`, `proto/`, and `sdks/python/` are Apache-2.0 licensed.
- **Commercial Boundary:** `packages/core/` and `cmd/` never import from `packages/ee/`.

## Core Components

| Component | Role |
| :--- | :--- |
| `sagad` | Execution-plane daemon hosting `sagad-gateway`, `saga-coord`, `comp-runner`, `outbox-worker`, and `gate-svc`. |
| `sagactl` | Control-plane CLI for manifest validation, shadow planning, blast-radius fuzzing, approvals, rollback, DLQ triage, and audit verification. |
| `sagad-gateway` | MCP `2026-07-28` Streamable HTTP listener (`127.0.0.1:8080`) and Admin gRPC listener (`127.0.0.1:9090` or `unix://`). |
| `policy-engine` | Deterministic fail-closed evaluator for `sagad.policy.yaml` (`ALLOW`, `GATE_APPROVAL`, `DELAY_OUTBOX`, `DENY`). |
| `saga-coord` | Deterministic 14-state saga FSM with reverse-order rollback planning and lease management. |
| `comp-runner` | Sandboxed executor for `http` (SSRF-hardened) and `postgres` (strictly parameterized `$1, $2`) OCS drivers. |
| `outbox-worker` | Background poller holding `delayed_recall` actions in `outbox_queue` until `dispatch_after` elapses. |
| `gate-svc` | Durable approval pauses (`AWAITING_GATE`) with replay-protected HMAC-SHA256 webhook callbacks. |
| `run-ledger` | Single-transaction state store supporting SQLite WAL (`modernc.org/sqlite`) and PostgreSQL 16+ (`pgx/v5`). |

## Five-Minute Offline Quickstart

The quickstart stack runs completely offline using `postgres:16` and a wire-compatible local `mockserver`.

```bash
docker compose -f examples/quickstart/docker-compose.yml up --build -d
```

Note: The canonical starter manifests in `compensators/` target production URLs (`https://api.stripe.com/...` and `https://hooks.example.com/...`) as reference templates. To route live quickstart calls to `http://mockserver:9999`, copy `compensators/` into a local directory and rewrite those URLs to `http://mockserver:9999` before mounting them into `sagad`.

Run the offline Python agent replay against `sagad-gateway`:

```bash
PYTHONPATH=sdks/python/src \
  SAGAD_GATEWAY_URL=http://127.0.0.1:8080 \
  SAGAD_AGENT_TOKEN=quickstart-agent-token \
  python examples/quickstart/agent/main.py
```

Inspect, reject, and roll back the paused run with `sagactl`:

```bash
export SAGAD_OPERATOR_TOKEN=quickstart-operator-token
sagactl runs list --admin-addr 127.0.0.1:9090
sagactl diff run_quickstart_001 --admin-addr 127.0.0.1:9090
sagactl reject run_quickstart_001 4 --operator ops_alice --reason "prompt injection" --admin-addr 127.0.0.1:9090
sagactl rollback run_quickstart_001 --admin-addr 127.0.0.1:9090
sagactl audit verify run_quickstart_001 --admin-addr 127.0.0.1:9090 --signing-key-env SAGAD_AUDIT_KEY
```

## Build from Source

Requires Go 1.26+.

```bash
go build -o bin/sagad ./cmd/sagad
go build -o bin/sagactl ./cmd/sagactl
```

## Running `sagad`

```bash
export SAGAD_AUDIT_KEY="<at-least-32-byte-secret>"
export SAGAD_AGENT_TOKEN="<agent-bearer-token>"
export SAGAD_OPERATOR_TOKEN="<operator-bearer-token>"

./bin/sagad \
  --db-driver sqlite \
  --db-dsn ./sagad.db \
  --manifests ./compensators \
  --policy ./examples/quickstart/sagad.policy.yaml \
  --agent-addr 127.0.0.1:8080 \
  --admin-addr 127.0.0.1:9090
```

Additional flags: `--version`, `--dev-insecure-no-auth`, `--allow-private-network`, `--allowed-origins`, `--gate-webhook-url`, `--gate-webhook-secret-env`, `--signing-key-env`, `--agent-token-env`, `--operator-token-env`, `--lease-ttl` (default `30s`), `--reaper-interval` (default `5s`).

## `sagactl` CLI Reference

### Offline / Spec / Simulation Commands

```bash
sagactl version
sagactl validate <path...> [--json]
sagactl add <pack> --registry <url-or-dir> --out <dir>
sagactl plan --trace <file> --manifests <dir> [--seed <file>] [--db <path-or-dsn>] [--policy <file>] [--signing-key-env SAGAD_AUDIT_KEY] [--signing-key-file <path>] [--json]
sagactl fuzz --trace <file> --manifests <dir> [--seed <file>] [--signing-key-env SAGAD_AUDIT_KEY] [--signing-key-file <path>] [--json]
sagactl audit verify <run_id> [--db <path-or-dsn> | --admin-addr <addr>] [--signing-key-env SAGAD_AUDIT_KEY] [--signing-key-file <path>] [--operator-token-env SAGAD_OPERATOR_TOKEN] [--operator-token-file <path>] [--json]
sagactl audit export <run_id> --db <path-or-dsn> [--signing-key-env SAGAD_AUDIT_KEY] [--signing-key-file <path>] [--out <receipt.json>]
```

### Live Daemon Operator Commands

Persistent flags: `--admin-addr` (default `127.0.0.1:9090`, env `SAGAD_ADMIN_ADDR`, supports `unix://`), `--operator-token-env` (default `SAGAD_OPERATOR_TOKEN`), `--operator-token-file <path>`, `--timeout` (default `15s`), `--json`. Raw token string flags are intentionally omitted to avoid leaking credentials in shell history or process arguments.

```bash
sagactl runs list [--limit 20]
sagactl diff <run_id>
sagactl approve <run_id> <step_seq> [--operator <id>] [--reason <text>]
sagactl reject <run_id> <step_seq> [--operator <id>] [--reason <text>]
sagactl rollback <run_id>
sagactl dlq list [--all]
sagactl dlq inspect <dlq_id>
sagactl dlq retry <dlq_id> [--ignore-drift] [--operator <id>]
sagactl dlq resolve <dlq_id> --note "<manual reconciliation note>"
sagactl watch <run_id> [--interval 500ms]
```

`sagactl rollback` exit codes: `0` on `COMPENSATED`, `2` on `PARTIALLY_COMPENSATED` (DLQ entry or irreversible exposure), `1` on transport/auth error.

## Python SDK (`sdks/python`)

Zero runtime dependencies (Python 3.10+ stdlib only):

```python
from sagad import AwaitingGateError, SagadClient

client = SagadClient(gateway_url="http://127.0.0.1:8080", agent_token="quickstart-agent-token")
with client.run(run_id="run_demo_001"):
    try:
        res = client.call_tool("stripe.customer_balance.credit", {
            "customer_id": "cus_9012",
            "amount_cents": 4500,
            "currency": "usd",
            "reason": "Delayed order credit",
        })
        print(res.state, res.extracted)
    except AwaitingGateError as exc:
        print(f"Paused for approval: run={exc.run_id} step={exc.step_seq}")
```

## Verification & Testing

```bash
go build ./...
go vet ./...
go test -race -count=1 -p=1 -cover ./...
go test -race -count=1 -v ./tests/chaos/...
go test -bench=. -benchmem -v ./benchmarks/...
PYTHONPATH=sdks/python/src python -m unittest discover -s sdks/python/tests -v
```

See [docs/architecture.md](docs/architecture.md), [docs/ocs-v0.1.md](docs/ocs-v0.1.md), [benchmarks/README.md](benchmarks/README.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md).
