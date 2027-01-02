# Sagad Configuration & Reference Guide

This guide holds the full daemon flag reference, environment variables, OCS v0.1 examples, policy limits, quickstarts, and benchmark notes extracted from the main [`README.md`](../README.md).

---

## Architecture Overview

- **Fail-closed by default:** Unbound tools, invalid input schemas, or ledger outages return typed JSON-RPC errors (`-32001` through `-32008`, `-32020`) instead of passing through.
- **Zero agent secret exposure:** Agents authenticate to `sagad-gateway` on port `8080` and never hold target database or Stripe keys; `comp-runner` injects credentials per call and scrubs secrets before logging.
- **Principal separation:** Operator actions (`approve`, `reject`, `rollback`, `dlq`) run on a separate Admin gRPC listener (`9090` / Unix socket) that rejects agent tokens.

See [`architecture.md`](architecture.md) and [`ocs-v0.1.md`](ocs-v0.1.md) for the complete design and spec.

---

## Daemon Flags (`sagad`)

| Flag | Env Var / Default | Description |
| :--- | :--- | :--- |
| `--db-driver` | `SAGAD_DB_DRIVER` (`sqlite`) | Ledger driver: `sqlite` or `postgres`. |
| `--db-dsn` | `SAGAD_DB_DSN` (`sagad.db`) | SQLite file path or PostgreSQL DSN. |
| `--manifests` | `SAGAD_MANIFESTS_DIR` (`compensators`) | Directory containing OCS v0.1 manifests. |
| `--policy` | `SAGAD_POLICY_FILE` | Optional `sagad.policy.yaml` path. |
| `--agent-addr` | `SAGAD_AGENT_ADDR` (`127.0.0.1:8080`) | Agent MCP HTTP listen address. |
| `--admin-addr` | `SAGAD_ADMIN_ADDR` (`127.0.0.1:9090`) | Admin gRPC listen address (or `unix:///path`). |
| `--tls-cert` / `--tls-key` | `SAGAD_TLS_CERT` / `SAGAD_TLS_KEY` | TLS 1.3 cert/key for Agent MCP HTTP listener (fail-closed if unpaired). |
| `--admin-tls-cert` / `--admin-tls-key` | `SAGAD_ADMIN_TLS_CERT` / `SAGAD_ADMIN_TLS_KEY` | TLS 1.3 cert/key for Admin gRPC listener (fail-closed if unpaired). |
| `--agent-token-env` | `SAGAD_AGENT_TOKEN` | Single legacy agent bearer token (mapped to `"default"`). |
| `--agent-tokens` | `SAGAD_AGENT_TOKENS` | Comma-separated `agent_id=token` pairs. |
| `--agent-tokens-file` | `SAGAD_AGENT_TOKENS_FILE` | File containing comma/newline-separated `agent_id=token` pairs. |
| `--operator-token-env` | `SAGAD_OPERATOR_TOKEN` | Single legacy operator bearer token (mapped to `"default-operator"`). |
| `--operator-tokens` | `SAGAD_OPERATOR_TOKENS` | Comma-separated `operator_id=token` pairs. |
| `--operator-tokens-file` | `SAGAD_OPERATOR_TOKENS_FILE` | File containing comma/newline-separated `operator_id=token` pairs. |
| `--signing-key-env` | `SAGAD_AUDIT_KEY` | Env var containing `>=32`-byte HMAC-SHA256 audit signing key. |
| `--audit-anchor-file` | `SAGAD_AUDIT_ANCHOR_FILE` | Append-only JSONL off-server audit anchor file. |
| `--audit-anchor-webhook` | `SAGAD_AUDIT_ANCHOR_WEBHOOK` | SSRF-checked HTTPS webhook URL for signed audit checkpoints. |
| `--metrics-addr` | `SAGAD_METRICS_ADDR` | Optional Prometheus `/metrics` listen address (disabled when empty). |
| `--require-verified-manifests` | `SAGAD_REQUIRE_VERIFIED_MANIFESTS` | Fail closed if any write manifest is unverified or modified after stamping. |
| `--lease-ttl` | `30s` | Step execution lease TTL. |
| `--reaper-interval` | `5s` | Expired lease reaper poll interval. |
| `--worker-id` | `SAGAD_WORKER_ID` | Unique worker ID (defaults to `<hostname>-<pid>-<8hex>`). |
| `--allowed-origins` | `SAGAD_ALLOWED_ORIGINS` | Comma-separated browser `Origin` allowlist. |
| `--gate-webhook-url` | `SAGAD_GATE_WEBHOOK_URL` | Optional approval gate webhook URL. |
| `--gate-webhook-secret-env` | `SAGAD_GATE_WEBHOOK_SECRET` | Env var containing gate webhook HMAC secret. |
| `--allow-private-network` | `false` | Allow private/loopback HTTP targets (local dev/tests only). |
| `--dev-insecure-no-auth` | `false` | Disable bearer auth for local development only. |
| `--watch-only` | `SAGAD_WATCH_ONLY` (`false`) | Run transparent non-blocking Watch-Only Shadow Mode proxy. |
| `--watch-upstream` | `SAGAD_WATCH_UPSTREAM` | Upstream HTTP/MCP URL observed in Watch-Only mode. |
| `--watch-db` | `SAGAD_WATCH_DB` (`sagad-watch.db`) | SQLite WAL telemetry path for Watch-Only mode. |
| `--undo-breaker-threshold` | `SAGAD_UNDO_BREAKER_THRESHOLD` (`3`) | Consecutive undo failures before tripping tool circuit breaker (`>= 1`). |
| `--version` | — | Print version and exit. |

---

## Shell Completion (`sagactl`)

With `sagactl` on your PATH, use the completion command for your shell.

**Bash** (add to `~/.bashrc` to persist):

```bash
source <(sagactl completion bash)
```

**Zsh** (with completion initialized via `autoload -Uz compinit && compinit`;
place the following after initialization in `~/.zshrc` to persist):

```zsh
source <(sagactl completion zsh)
```

**Fish** (automatically loaded in new shells):

```fish
mkdir -p ~/.config/fish/completions
sagactl completion fish > ~/.config/fish/completions/sagactl.fish
```

**PowerShell** (add to `$PROFILE` to persist):

```powershell
sagactl completion powershell | Out-String | Invoke-Expression
```

---

## Security & Operations Details

### Watch-Only Shadow Mode & Readiness Reports

Deploy non-blocking observation ahead of any existing HTTP or MCP endpoint without breaking or blocking traffic:

```bash
sagad --watch-only --watch-upstream http://127.0.0.1:3000 --agent-addr 127.0.0.1:8080 --watch-db sagad-watch.db
# or via sagactl:
sagactl watch proxy --listen 127.0.0.1:8080 --upstream http://127.0.0.1:3000 --manifests ./compensators --db sagad-watch.db
# inspect coverage over the last 7 days:
sagactl watch report --db sagad-watch.db --since 7d --format text
```

All telemetry in `watch_events` scrubs bearer tokens, API keys, and DSN credentials via `packages/core/redact` before writing to SQLite.

### Preview a verification plan

Use `sagactl verify --dry-run` to inspect the proposed steps before connecting to a target.

```bash
sagactl verify --dry-run --manifest compensators/stripe/customer_balance_credit.yaml
sagactl verify --dry-run --probe ./read.sh --act ./write.sh --undo ./refund.sh --runs 3 --json
sagactl verify --dry-run --chain examples/verify-chain/chain.yaml
```

The preview reads local manifest, suite or chain definitions. It lists operations and candidate fault phases for each target. Runtime conditions such as approval gates, missing drift hooks or responses from earlier steps can still cause phases to be skipped. A preview gives no pass or fail verdict.

Commands, payloads and credentials are omitted. URLs and header values are masked. The preview bypasses watch mode, environment and input files, resets, hooks, probes, transports and ledger initialization. It writes only to standard output, even with report or stamp flags. Use `--json` for structured output or `--quiet` for a summary.

### Repeat an undo in script mode

Use `--repeat-undo N` on a disposable test target to check that retrying a compensation does not issue another refund. For example, this runs one initial undo and four retries in each of three independent trials:

```bash
sagactl verify --probe ./read.sh --act ./write.sh --undo ./refund.sh --repeat-undo 5 --runs 3 --reset ./reset.sh
```

The default is two calls (one retry). Set it to one to skip the retry phase. Other phases can still call undo. After the first successful undo, the verifier saves the normalized state S2. Each retry reuses the call key and action output, waits for `--settle-ms`, then probes the state again. The first error or difference fails the phase, even when the new balance would still satisfy `--compensation-rule`. Keep refund counters and other evidence of duplicate operations out of `--ignore-fields`.

### Verify Torture Mode, Leftovers Report & PR Comments

Additional `sagactl verify` options for deeper fault hardening and CI triage:
- `--torture` (alias `--nastier`): adds `LATE_UNDO_REPLAY`, `ODD_INPUTS_AND_CHAINS` (exact `9007199254740993` `json.Number` vs `float64`, `0`, `-1`, Unicode/emojis, seeded LIFO chains via `--seed`), and `MIDFLIGHT_PERMISSION_REVOKE` (`UNDO_PERMISSION_DENIED` check).
- `--concurrent-act <cmd>`: interleaves an Agent B mutation between Agent A act and undo (`CONCURRENT_AGENT_SURVIVAL`) to detect stale snapshot overwrites.
- `--leftovers-out <path>`: writes a scrubbed JSON Leftovers Report (`ResidualDiffs`, `Undone`, declared `spec.leftovers` / `spec.irreversible_side_effects`, and recommendations) on failure or `UNDO_PERMISSION_DENIED`.
- `sagactl pr-comment`: posts or updates a sticky `<!-- sagad-verify-pr-comment -->` summary on GitHub PRs and optionally flags changed mutating handlers (`--scan-unverified`). Pass `--report-json` with this run's verify JSON and `--previous-report` with a previous run's JSON to add a trend table (newly fixed, newly failing, changed, new, removed, unchanged). Wiring the trend into `action.yml` with a cached history artifact is a follow-up, not part of this change.

### Agent Cleanliness Scorer (`sagactl score`)

Score any AI agent task from `0` to `100` on unintended sandbox mutations (exits `0` if `score >= --min-score`, `2` if dirty/below threshold, `1` on probe error):

```bash
sagactl score --probe ./read.sh --task ./run_agent.sh \
  --control-probe ./read_ctrl.sh --ignore-fields updated_at,etag \
  --expected-diff expected.json --min-score 100 --timeout 5m \
  --junit score.xml --report-out score.json
```

### Runtime Undo Guards & Circuit Breakers

- **Pre-act `spec.undo_preflight`:** Probes HTTP/MCP undo viability (permissions + `assertions`) before dispatching the forward write; errors, `401`/`403`, or timeouts fail closed into `AWAITING_GATE` (`UNDO_PRECHECK_FAILED`).
- **Point of no return `spec.undoable_until`:** Persists `undo_deadline_at` (`max_undo_window`) on forward commit and evaluates `state_guards` before compensation; boundary violations halt undo cleanly into `UNDO_WINDOW_EXPIRED` with a redacted Leftovers Report.
- **Repeated-failure circuit breaker:** Trips tools to `OPEN_REQUIRE_APPROVAL` after `SAGAD_UNDO_BREAKER_THRESHOLD` consecutive undo failures (default `3`). Manage breakers offline or against live ledgers:
  - `sagactl tool status [--db sagad.db] [--format text|json]`
  - `sagactl tool reset <tool-name> --reason "<why>" [--verify-manifest <path> | --force]`

### Python `@undoable(revert=...)` & Verify Bridge

Use `UndoContext` / `AsyncUndoContext` (backed by `contextvars.ContextVar` for async isolation) and test Python functions directly with `sagactl verify`:

```bash
sagactl verify \
  --probe "python -m sagad.verify mypkg:grant_credit --mode probe --args-json '{\"id\":\"c1\"}'" \
  --act   "python -m sagad.verify mypkg:grant_credit --mode act   --args-json '{\"id\":\"c1\"}'" \
  --undo  "python -m sagad.verify mypkg:grant_credit --mode undo  --args-json '{\"id\":\"c1\"}'"
```

### Server-Verified Per-Approver Tokens

Pass `--operator-tokens alice=tok_a,bob=tok_b` (`SAGAD_OPERATOR_TOKENS`) or `--operator-tokens-file <path>`. Admin gRPC compares tokens in constant time, attaches the verified `operator_id` to context, and rejects mismatched `--operator` claims with `PermissionDenied` (`ErrOperatorIdentityMismatch`). Duplicate tokens or agent/operator collisions fail closed at startup.

### Custom CA Verification

Pass `--ca-cert <pem>` (or `SAGAD_CA_CERT`) to `sagactl` for Admin gRPC TLS verification, or `ca_cert="<pem>"` to `SagadClient(...)` in Python.

### Off-Server Audit Hash Anchors

Whenever a run reaches a terminal state, `sagad` emits a signed checkpoint `{run_id, final_status, final_seq, head_hash, anchored_at, signature}` to configured anchors. Verify local ledgers against them:

```bash
sagactl audit verify <run_id> --db sagad.db --anchor-file /mnt/audit/anchors.jsonl
sagactl audit verify <run_id> --db sagad.db --expected-head-hash <hex>
```

### Prometheus `/metrics`

Pass `--metrics-addr 127.0.0.1:9100` (`SAGAD_METRICS_ADDR`) to expose zero-dependency Prometheus text-format (`0.0.4`) metrics:
- `sagad_steps_total{tool,state}`
- `sagad_rollbacks_total{final_status}`
- `sagad_dlq_entries_total{reason}`
- `sagad_unknown_reconciliations_total{outcome}`
- `sagad_step_duration_seconds`

---

## Cumulative Policy Caps (`policy.sagad.io/v1alpha1`)

Rules in `sagad.policy.yaml` support optional `cumulativeLimit`:

```yaml
cumulativeLimit:
  field: amount_cents
  maxTotal: 10000
  scope: entity          # "run" or "entity"
  groupByField: customer_id
  window: 1h
  action: GATE_APPROVAL  # "GATE_APPROVAL" or "DENY"
```

Active ledger states counted toward the cap: `COMMITTED`, `EXECUTING`, `AWAITING_GATE`, `OUTBOX_HELD`, and `UNKNOWN`.

---

## OCS v0.1 Conditional CAS (`If-Match` / `ETag`) & `reversibilityGuard`

- On HTTP APIs without conditional write headers, `strict_cas` is a read-then-write check and cannot prevent a concurrent write arriving between `preflight` and `forward`/`compensate`.
- For APIs supporting optimistic concurrency, configure `driftCheck.etagPath` and `driftCheck.ifMatchHeader` so HTTP `412 Precondition Failed` maps directly to `ErrDriftDetected` and routes to DLQ.
- Use `spec.reversibilityGuard` (`condition`, `onViolation: escalate_gate | route_dlq`, `reason`) for conditional reversibility (such as Stripe credits already consumed by a finalized invoice).
- Optionally declare `spec.leftovers` or `spec.irreversible_side_effects` (`kind`, `description`, `suggested_remediation`, `draft_template`) so partial compensation or `UNDO_PERMISSION_DENIED` rollbacks emit actionable Leftovers Reports.

See [`../schemas/ocs-v0.1.json`](../schemas/ocs-v0.1.json) for the full schema.

---

## Honest `sagactl plan` (`--live-preflight` vs `[SYNTHETIC]`)

- Offline `sagactl plan` runs stamp initial before-states with `[SYNTHETIC]` (`"state_source": "synthetic"` in `--json`) and print a header confirming no live target was queried.
- Pass `--live-preflight` (and `--allow-private-network` for local test targets) to seed initial state from read-only `preflight` queries without executing `forward` or `compensate`.

---

## Quickstart 1: Pre-Flight Shadow Plan & Fuzzing (No Docker)

```bash
git clone https://github.com/ArulSrivastva/Sagad.git
cd Sagad
make build

./bin/sagactl validate ./compensators/
./bin/sagactl plan \
  --trace ./examples/quickstart/fixtures/injected_ticket.jsonl \
  --manifests ./compensators/ \
  --policy ./examples/quickstart/sagad.policy.yaml
./bin/sagactl fuzz \
  --trace ./examples/quickstart/fixtures/injected_ticket.jsonl \
  --manifests ./compensators/
```

## Quickstart 2: Live Multi-System Gate & Rollback (Docker Compose)

```bash
docker compose -f examples/quickstart/docker-compose.yml up --build -d

PYTHONPATH=sdks/python/src \
  SAGAD_GATEWAY_URL=http://127.0.0.1:8080 \
  SAGAD_AGENT_TOKEN=quickstart-agent-token \
  python examples/quickstart/agent/main.py

export SAGAD_OPERATOR_TOKEN=quickstart-operator-token
export SAGAD_AUDIT_KEY="demo-audit-signing-key-32-bytes-minimum!!"
./bin/sagactl diff run_quickstart_001
./bin/sagactl reject run_quickstart_001 4 --reason "prompt_injection_detected"
./bin/sagactl rollback run_quickstart_001
./bin/sagactl audit verify run_quickstart_001 --admin-addr 127.0.0.1:9090 --signing-key-env SAGAD_AUDIT_KEY
```

To route live quickstart calls to `http://mockserver:9999`, copy `compensators/` into a local directory and rewrite production URLs before mounting them into `sagad`.

---

## Python SDK (`sagad`)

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

## Trace Export (`--trace-out`)

`sagactl verify` and `sagactl score` can write what they did as OpenTelemetry spans, without any OpenTelemetry SDK.

```bash
sagactl verify --probe ./probe.sh --act ./act.sh --undo ./undo.sh --trace-out verify-trace.jsonl
sagactl score --probe ./probe.sh --task ./task.sh --trace-out score-trace.jsonl
```

Each line is one OTLP/JSON trace request, which the Collector's `otlpjsonfile` receiver reads: a root span per run (per trial with `--runs`, per target with `--suite`) and a child per phase, or per probe and task for `score`. Phase spans carry `retry` and `fault_injection` events. Attribute values go through the same redaction as reports. The file is overwritten on every invocation, including each re-run under `--watch-files`, and `sagactl score compare` does not write one.

---

## Multi-API Verification Suites & Live Sandbox

```bash
# Requires target secrets/mock URLs depending on suite entries (e.g., SAGAD_STRIPE_TEST_KEY,
# SAGAD_SECRET_GITHUB_TOKEN / GITHUB_TOKEN, SAGAD_SECRET_LINEAR_API_KEY, SAGAD_SECRET_SLACK_BOT_TOKEN, SAGAD_GITHUB_MOCK_URL, etc.)
sagactl verify --suite examples/verify-suite/suite.yaml --report-out verify-report.md

# Verify up to 4 targets at once. Results stay in suite file order. Leave the
# default of 1 if two targets write to the same sandbox records.
sagactl verify --suite examples/verify-suite/suite.yaml --concurrency 4

# Env-gated live tests: set SAGAD_STRIPE_TEST_KEY, SAGAD_TEST_POSTGRES_DSN,
# and/or GITHUB_TOKEN + SAGAD_GITHUB_SANDBOX_REPO
make verify-live
```

---

## Record & Replay (`--record` / `--replay`)

Record what the sandbox answers once, then verify offline against that file. The cassette sits between the fault proxy and the target, so faults are injected the same way in both runs.

```bash
# Manifest mode (http driver): --target-url is needed to record, not to replay.
sagactl verify --manifest refund.yaml --input input.json --target-url http://127.0.0.1:9998 --record cassette.json
sagactl verify --manifest refund.yaml --input input.json --replay cassette.json

# Script mode: every command, probes included, has to call $SAGAD_FAULT_PROXY_URL.
sagactl verify --probe ./probe.sh --act ./act.sh --undo ./undo.sh --fault-proxy-upstream http://127.0.0.1:9998 --record cassette.json
sagactl verify --probe ./probe.sh --act ./act.sh --undo ./undo.sh --replay cassette.json
```

- Requests must arrive in the recorded order with the same method, path, query, and body. Headers and host are not compared. Anything else, including a recorded request that is never made, fails the run and nothing goes to the network.
- Run IDs and `SAGAD_CALL_KEY` values are derived from the cassette, so they match between runs. Commands that put their own timestamps or random values in a request cannot be replayed.
- Only traffic through the proxy is recorded. A probe that reads a database directly still needs that database.
- A manifest with a `credentialRef` still resolves it during replay; any placeholder value will do.
- Before writing, credential headers and cookies, sensitive query, form, and JSON fields, and known token shapes are redacted. A secret in a URL path or under an unusual field name is not recognized, so read a cassette before committing it.
- MCP mode, `--chain`, `--suite`, `--runs`, and `--stamp` with `--replay` are not supported.

---

## Multi-Step Chains (`--chain`)

`sagactl verify --chain` breaks a run of several systems in every gap between two steps and rolls it back. The steps run in order and take the same fields as a suite target, plus `driftHook` and `ignoreFields`:

```yaml
name: order-credit
steps:
  - name: order                         # unique in the chain
    manifest: ./order.yaml              # relative to this file, like inputFile
    postgresDsnEnv: SAGAD_ORDERS_DSN
    input: { order_id: ord_8821, new_status: disputed }
    driftHook: sh ./cancel_order.sh     # changes the target from outside
    ignoreFields: [updated_at]          # not compared (keys or dot-paths)
  - name: credit
    manifest: ./credit.yaml
    targetUrlEnv: SAGAD_MOCK_URL        # needed to drop the answer of this step
    input: { customer_id: cus_9012, amount_cents: 4500, currency: usd, reason: late }
```

| Row (gap between steps 1 and 2) | What happens in the gap | What the rollback has to reach |
| :--- | :--- | :--- |
| `CHAIN_CRASH_1_2` | The process dies. A new executor opens the same ledger file. | Every step is undone, the last one first, and every target is back at its state from before the case. |
| `CHAIN_TIMEOUT_1_2` | Step 2 writes, but the fault proxy drops the answer. | The same for the steps before it. Step 2 is undone if its outcome can be found out, otherwise it is in the DLQ. |
| `CHAIN_DRIFT_1_2` | The `driftHook` of step 1 changes its target. | Step 1 is in the DLQ and its target keeps the value from outside. The steps before it are undone. |

- **Isolation:** Every case has its own ledger and probes its own baseline. After a timeout case the verifier takes the lost write back, so the next case finds a clean target.
- **`FAIL`:** The detail names the step and the difference. A forward that does not change its target fails too, because an undo of nothing always looks perfect.
- **`SKIP`:** The step has no `driftHook`, or the next step sends no write whose answer could get lost: it has no HTTP `targetUrl`, is held in the outbox, only reads, or waits for an approval. Only the last step may wait for an approval.
- **`driftHook`:** Runs with `sh -c` (`cmd /C` on Windows) in the current directory. It has to make a change that the undo must refuse. For a Stripe balance credit that is a reversal of the same transaction, not an unrelated one. The last step needs no hook, there is no gap after it.
- **Flags:** `--json`, `--markdown`, `--junit`, `--junit-out`, `--leftovers-out`, `--report-out`, and the exit codes work as for a single tool. Flags that describe a single tool are rejected, and so is a `targetUrlEnv` that is not set, because the chain would write to the URL in the manifest.

### Randomized trials (`--trials N --seed S`)

`sagactl verify --chain chain.yaml --trials 20 --seed 100` replaces the fixed rows with 20 trials seeded 100 to 119. Each seed picks one step order and one of the three faults in one gap, and gives one row such as `CHAIN_SEED_104_DRIFT_1_2`. The detail lists the order, and a failing row ends with the command flags that repeat it: `--trials 1 --seed 104`.

Steps stay in file order unless they say otherwise with `dependsOn`, which lists earlier steps by name. `dependsOn: []` lets a step run anywhere:

```yaml
  - name: notify
    manifest: ./notify.yaml
    dependsOn: [order]                  # after order, in any position relative to credit
```

A step that waits for an approval stays last. A seed gives the same order and fault as long as the chain file is unchanged; whether the row fails again also depends on the targets being in the same state.

[`examples/verify-chain/chain.yaml`](../examples/verify-chain/chain.yaml) runs PostgreSQL, Stripe, and a webhook against the quickstart mocks.

---

## Reliability & Benchmarks

- **Crash recovery (`make chaos`):** Verified across 20 out-of-process mid-flight daemon kills (`tests/chaos/`) with zero duplicate Stripe mutations and 100% HMAC audit integrity.
- **Measured overhead (`make bench`):**
  - `policy-engine` evaluation: `187.4 ns/op` (`336 B/op`, `4 allocs/op`)
  - End-to-end `sagad-gateway` + SQLite WAL (`n=200`, instant loopback target): `p50=21.11ms`, `p95=27.15ms`, `p99=30.05ms`
  - See [`../benchmarks/README.md`](../benchmarks/README.md) for hardware details and the PostgreSQL 16 variant.
