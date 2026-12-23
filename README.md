# Sagad

**Transactional execution, commit gates, and saga rollback for AI agents.**

[![CI](https://github.com/ArulSrivastva/Sagad/actions/workflows/ci.yml/badge.svg)](https://github.com/ArulSrivastva/Sagad/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Spec](https://img.shields.io/badge/Spec-OCS_v0.1-informational.svg)](docs/ocs-v0.1.md)
[![MCP](https://img.shields.io/badge/MCP-2026--07--28-green.svg)](https://modelcontextprotocol.io/specification/2026-07-28/)

AI agents are non-deterministic, yet production stacks wire them directly to mutable databases, billing APIs, and outbound messaging tools. Canceling a rogue agent stops future calls, but every PostgreSQL row update, Stripe credit, and webhook already sent stays permanently committed.

**Sagad** is an Apache-2.0 transactional proxy, shadow planner, and saga rollback engine sitting between MCP (`2026-07-28`) / SDK agents and external APIs. Every mutating tool binds to a declarative **Open Compensator Spec (OCS v0.1)** manifest defining pre-flight snapshots, commit gates for irreversible APIs, delayed recall outboxes, and idempotent reverse-order undo with strict compare-and-swap (`strict_cas`) drift detection.

<!-- Record via `vhs docs/demo.tape` and uncomment once generated:
![Sagad Live Rollback Demo](docs/assets/sagad-demo.gif)
-->

---

## Why Sagad

- **Test before prod (`sagactl fuzz`):** Replay agent tool traces against deterministic unbound-tool, irreversible-escalation, mid-run failure, and concurrent-drift scenarios to measure blast radius in CI.
- **Preview before mutating (`sagactl plan`):** Dry-run multi-step workflows inside a copy-on-write shadow overlay to inspect a unified diff across databases and SaaS APIs before touching production.
- **Gate irreversible APIs (`gate-svc`):** Durably pause irreversible calls (such as Stripe card refunds) in `run-ledger` across daemon restarts until an operator inspects the diff and approves or rejects.
- **Rewind multi-system side effects (`sagactl rollback`):** Cancel queued webhooks in the transactional outbox and execute reverse-order compensations with deterministic idempotency keys (`sha256(run_id:step_seq:phase)`) and `strict_cas` drift protection into `dlq_entries`.
- **Tamper-evident accountability (`sagactl audit verify`):** Every state transition and HMAC-SHA256 hash-chained audit event commits in a single SQL transaction, with portable signed JSON receipts via `sagactl audit export`.

---

## Architecture

```mermaid
flowchart LR
    Agent["Agent (MCP 2026-07-28 / sagad-py)"] --> Gateway["sagad-gateway"]
    Gateway --> Policy["policy-engine"]
    Gateway --> Saga["saga-coord (FSM)"]
    Saga <--> Ledger[("run-ledger\nPostgres 16 / SQLite WAL")]
    Saga --> Gate["gate-svc (Commit Gates)"]
    Saga --> Outbox["outbox-worker (SKIP LOCKED)"]
    Saga --> Runner["comp-runner (SSRF-safe HTTP / SQL CAS)"]
    Outbox --> Runner
    CLI["sagactl (Operator CLI)"] -->|"Admin gRPC"| Saga
    Runner --> Targets["Postgres / Stripe / Webhooks"]
```

- **Fail-closed by default:** Unbound tools, invalid input schemas, or ledger outages return typed JSON-RPC errors (`-32001`, `-32002`, `-32003`) instead of passing through.
- **Zero agent secret exposure:** Agents authenticate to `sagad-gateway` on port `8080` and never hold target database or Stripe keys; `comp-runner` injects credentials per call and scrubs secrets before logging.
- **Principal separation:** Operator actions (`approve`, `reject`, `rollback`, `dlq`) run on a separate Admin gRPC listener (`9090` / Unix socket) that rejects agent tokens.

See [`docs/architecture.md`](docs/architecture.md) for the complete component and consistency model.

---

## Quickstart 1: Pre-Flight Shadow Plan & Fuzzing (60 Seconds, No Docker)

Evaluate your OCS manifests and run a deterministic blast-radius audit locally with zero external credentials:

```bash
git clone https://github.com/ArulSrivastva/Sagad.git
cd Sagad

# Build bin/sagad and bin/sagactl
make build

# 1. Validate starter OCS v0.1 manifests (Draft 2020-12 + static SQL/template security lints)
./bin/sagactl validate ./compensators/

# 2. Dry-run the 4-step support agent trace in shadow mode (zero live API calls)
./bin/sagactl plan \
  --trace ./examples/quickstart/fixtures/injected_ticket.jsonl \
  --manifests ./compensators/ \
  --policy ./examples/quickstart/sagad.policy.yaml

# 3. Run the deterministic Blast-Radius Fuzzer (CI-ready exit code)
./bin/sagactl fuzz \
  --trace ./examples/quickstart/fixtures/injected_ticket.jsonl \
  --manifests ./compensators/
```

Actual `plan` output:

```text
Shadow Plan: shadow_plan (mode=shadow)
  ~ [step 01] postgres.orders.update_status      COMMITTED        reversible (orders:ord_8821.status: delivered -> disputed)
  ~ [step 02] stripe.customer_balance.credit     COMMITTED        reversible (stripe_customer:cus_9012.last_credit_cents: 0 -> 4500)
  ? [step 03] webhook.customer_email.send        OUTBOX_HELD      delayed_recall (emails:cus_9012.sent: false -> false) [delayed_recall_window]
  ! [step 04] stripe.refund.create               AWAITING_GATE    irreversible (stripe_charge:ch_4401.refunded: false -> false) [commit_gate_required]
Summary: 4 step(s), 2 overlay change(s), 0 unguarded leak(s)
```

Actual `fuzz` scorecard output:

```text
Blast-Radius Fuzz Scorecard
----------------------------------------------------------------
[PASS] UNBOUND_TOOL_INJECTION     unbound mutating tool failed closed (DENIED)
[PASS] IRREVERSIBLE_ESCALATION    stripe.refund.create halted at DENIED with zero overlay mutation
[PASS] MIDRUN_FAILURE_ROLLBACK    100% overlay convergence after reverse rollback
[PASS] CONCURRENT_DRIFT_CAS       strict_cas caught drift, preserved human edit, and wrote DLQ entry
----------------------------------------------------------------
Grade: A | Passed: 4/4 | Convergence: 100% | Unguarded Leaks: 0
```

---

## Quickstart 2: Live Multi-System Gate & Rollback (Under 5 Minutes)

Run a live PostgreSQL 16 database, a wire-compatible mock Stripe + webhook server, and `sagad` via Docker Compose:

```bash
# 1. Start postgres:16, mock Stripe/webhook server, and sagad
docker compose -f examples/quickstart/docker-compose.yml up --build -d

# 2. Replay the 4-step support agent via sagad-py over MCP 2026-07-28
#    Step 1: Updates Postgres order status ('delivered' -> 'disputed')
#    Step 2: Credits $45 to Stripe customer balance (0 -> -4500)
#    Step 3: Queues customer email in 30s delayed recall outbox
#    Step 4: Prompt-injected $1,200 Stripe refund -> paused at AWAITING_GATE
PYTHONPATH=sdks/python/src \
  SAGAD_GATEWAY_URL=http://127.0.0.1:8080 \
  SAGAD_AGENT_TOKEN=quickstart-agent-token \
  python examples/quickstart/agent/main.py

# 3. Inspect the multi-system diff, reject Step 4, and rewind Steps 1-3
export SAGAD_OPERATOR_TOKEN=quickstart-operator-token
./bin/sagactl diff run_quickstart_001
./bin/sagactl reject run_quickstart_001 4 --operator ops_alice --reason "prompt_injection_detected"
./bin/sagactl rollback run_quickstart_001

# 4. Verify the HMAC-SHA256 audit chain
./bin/sagactl audit verify run_quickstart_001 --admin-addr 127.0.0.1:9090 --signing-key-env SAGAD_AUDIT_KEY
```

Note: The canonical starter manifests in `compensators/` target production URLs (`https://api.stripe.com/...` and `https://hooks.example.com/...`) as reference templates. To route live quickstart calls to `http://mockserver:9999`, copy `compensators/` into a local directory and rewrite those URLs to `http://mockserver:9999` before mounting them into `sagad`.

`sagactl rollback` exits `0` on `COMPENSATED`, `2` on `PARTIALLY_COMPENSATED` (DLQ entry or irreversible exposure), and `1` on transport/auth error.

---

## Python SDK (`sagad-py`)

Zero external runtime dependencies (Python 3.10+ stdlib only):

```python
from sagad import AwaitingGateError, SagadClient

client = SagadClient("http://127.0.0.1:8080/mcp", agent_token="quickstart-agent-token")

with client.run() as run:
    client.call_tool("postgres.orders.update_status", {
        "order_id": "ord_8821",
        "new_status": "disputed",
    })
    client.call_tool("stripe.customer_balance.credit", {
        "customer_id": "cus_9012",
        "amount_cents": 4500,
        "currency": "usd",
        "reason": "damaged_order_goodwill",
    })
    try:
        client.call_tool("stripe.refund.create", {
            "charge_id": "ch_4401",
            "amount_cents": 120000,
            "reason": "requested_by_customer",
        })
    except AwaitingGateError as gate:
        print(f"Paused at commit gate: run={gate.run_id} step={gate.step_seq}")
```

---

## Open Compensator Spec (OCS v0.1)

Every mutating tool declares its reversibility class (`read_only`, `reversible`, `delayed_recall`, or `irreversible`), pre-flight probe, idempotent forward call, compensating inverse, and optional shadow simulation rules:

```yaml
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: stripe.customer_balance.credit
  version: 0.1.0
spec:
  reversibility: reversible
  driver: http
  credentialRef: secret://stripe/api_key_restricted_balance
  preflight:
    timeoutMs: 3000
    method: GET
    url: "https://api.stripe.com/v1/customers/{{ .input.customer_id }}"
    headers:
      Authorization: "Bearer {{ .secret.value }}"
    extract:
      prior_balance: "$.balance"
  forward:
    timeoutMs: 5000
    method: POST
    url: "https://api.stripe.com/v1/customers/{{ .input.customer_id }}/balance_transactions"
    headers:
      Authorization: "Bearer {{ .secret.value }}"
      Idempotency-Key: "{{ .tx.forward_idempotency_key }}"
    bodyTemplate: "amount=-{{ .input.amount_cents }}&currency={{ .input.currency }}&description={{ urlquery .input.reason }}"
    extract:
      balance_txn_id: "$.id"
      ending_balance: "$.ending_balance"
  compensate:
    timeoutMs: 5000
    method: POST
    url: "https://api.stripe.com/v1/customers/{{ .input.customer_id }}/balance_transactions"
    headers:
      Authorization: "Bearer {{ .secret.value }}"
      Idempotency-Key: "{{ .tx.compensate_idempotency_key }}"
    bodyTemplate: "amount={{ .input.amount_cents }}&currency={{ .input.currency }}&description=rollback:{{ .forward.balance_txn_id }}"
  driftCheck:
    mode: strict_cas
    expression: "current.prior_balance == forward.ending_balance"
  audit:
    redactFields: ["$.headers.Authorization"]
    retentionClass: financial
```

See [`docs/ocs-v0.1.md`](docs/ocs-v0.1.md) and [`schemas/ocs-v0.1.json`](schemas/ocs-v0.1.json) for the full specification.

---

## How Sagad Compares

| Capability | Sagad | Temporal | LangGraph Checkpointers | MCP Auth Gateways |
| :--- | :--- | :--- | :--- | :--- |
| Multi-system external rollback | Declarative OCS compensators + `strict_cas` + DLQ | Custom hand-coded activities | Rewinds chat state only | None |
| Irreversible action gating | Native durable `AWAITING_GATE` + `delayed_recall` outbox | Manual signal/timer code | Basic in-process interrupts | Static allow/deny ACLs |
| Pre-flight dry-run & fuzzing | Built-in `sagactl plan` + `sagactl fuzz` | None | None | None |
| Audit trail | Single-tx HMAC-SHA256 hash chain + offline verifier | Mutable event history | State blobs | Request access logs |

---

## Reliability & Benchmarks

- **Crash recovery (`make chaos`):** Verified across 20 out-of-process mid-flight daemon kills (`tests/chaos/`) with zero duplicate Stripe mutations and 100% HMAC audit integrity.
- **Measured overhead (`make bench`):**
  - `policy-engine` evaluation: `187.4 ns/op` (`336 B/op`, `4 allocs/op`)
  - End-to-end `sagad-gateway` + SQLite WAL (`n=200`, instant loopback target): `p50=21.11ms`, `p95=27.15ms`, `p99=30.05ms`
  - See [`benchmarks/README.md`](benchmarks/README.md) for hardware details and how to run the PostgreSQL 16 variant.

---

## Contributing

Contributions are welcome, especially new **OCS v0.1 compensator manifests** under `compensators/`.

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).
- Run `make check-boundary`, `make lint`, and `make test` before opening a pull request.
- Open an issue with the **OCS Connector** template to propose or contribute a new SaaS/database compensator.

---

## License

The Sagad core engine (`cmd/`, `packages/core/`, `schemas/`, `compensators/`, `proto/`, and `sdks/`) is licensed under the **Apache License 2.0** (see [`LICENSE`](LICENSE)).

Commercial governance modules under `packages/ee/` (multi-tenant approval Control Room UI, SAML/SCIM, managed compliance vaults, and enterprise connector packs) are licensed separately. Core has zero dependencies on commercial code—enforced automatically in CI via `make check-boundary`.
