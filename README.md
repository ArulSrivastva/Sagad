# Sagad

**CI tests for AI agents and backend tools that write real data.**

Unit tests mock away real databases and APIs, so broken rollbacks, post-timeout duplicate writes, and unintended edits to untouched records slip into production. Sagad runs your actual write tools and agents against real staging or test state (`S0 -> S1 -> S2`), injects realistic faults, and fails CI with redacted state diffs.

[![CI](https://github.com/ArulSrivastva/Sagad/actions/workflows/ci.yml/badge.svg)](https://github.com/ArulSrivastva/Sagad/actions/workflows/ci.yml)
[![Live Sandbox Verify](https://github.com/ArulSrivastva/Sagad/actions/workflows/sandbox-verify.yml/badge.svg)](https://github.com/ArulSrivastva/Sagad/actions/workflows/sandbox-verify.yml)
[![Latest Release](https://img.shields.io/github/v/release/ArulSrivastva/Sagad)](https://github.com/ArulSrivastva/Sagad/releases/latest)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/sagad)](https://pypi.org/project/sagad/)
[![Go Reference](https://pkg.go.dev/badge/github.com/ArulSrivastva/Sagad.svg)](https://pkg.go.dev/github.com/ArulSrivastva/Sagad)

[Why Sagad](#why-sagad) · [Architecture](#architecture) · [Quickstart](#quickstart) · [Core Commands](#core-commands) · [GitHub Actions](#step-5--add-to-github-actions-ci) · [Examples](#examples--repository-layout) · [Limitations](#honest-limitations--security) · [Contributing](#contributing--license)

---

## Why Sagad

Mocks can pass even when an undo endpoint returns `200 OK` without restoring state, a retry duplicates a committed write after a dropped response, or an agent mutates a row it should never have touched. Sagad exercises real write paths against disposable test or staging state and compares snapshots before acting (`S0`), after acting (`S1`), and after undoing (`S2`).

### See It Catch a Bug in 10 Seconds

```bash
sagactl demo
```

Real output captured from `sagactl demo`:

![A broken rollback exits with code 2 and a working rollback passes](docs/assets/demo.gif)

```text
Sagad Zero-Setup Demo (embedded SQLite ledger + strict in-process Stripe simulator)

[1/2] Testing lying no-op undo (target returns 200 OK without restoring balance)...
Sagad Fault Verification Report: demo.stripe.customer_balance.credit (mode=manifest)
PHASE                            STATUS     TIME  DETAIL
HAPPY_PATH_ROUNDTRIP             FAIL[LEFT_OVER]        85ms  target state NOT restored after undo (silent leak): S0={"prior_balance":0} S1={"prior_balance":-4500} S2={"prior_balance":-4500}
CLIENT_RETRY_DEDUP               FAIL                   77ms  dedup rollback leaked state: S0={"prior_balance":-4500} S2={"prior_balance":-9000}
MID_FORWARD_TIMEOUT_UNKNOWN      PASS                   62ms  dropped response entered UNKNOWN and failed safe (PARTIALLY_COMPENSATED, dlq=1, S2={"prior_balance":-13500})
CONCURRENT_DRIFT_CAS             SKIP                    0ms  no --drift-hook supplied for external state mutation
MID_COMPENSATE_CRASH_RECOVERY    FAIL                  137ms  target state NOT restored after compensation crash recovery: S0={"prior_balance":-13500} S1={"prior_balance":-18000} S2={"prior_balance":-18000}
GUARD_OR_GATE_BOUNDARY           SKIP                    0ms  no --guard-setup-hook configured to place live target into guard-blocking state
Summary: 1 passed, 3 failed, 0 unverified, 2 skipped (361ms)

Leftovers Report: demo.stripe.customer_balance.credit (reason=RESIDUAL_STATE_AFTER_UNDO)
  What was undone:
    - (none confirmed)
  What is left over:
    - Residual $.prior_balance: expected 0, still -4500
    - Residual $.prior_balance: expected -13500, still -18000

[2/2] Testing fixed idempotent undo (all 6 fault phases)...
Sagad Fault Verification Report: demo.stripe.customer_balance.credit (mode=manifest)
PHASE                            STATUS     TIME  DETAIL
HAPPY_PATH_ROUNDTRIP             PASS[RESTORED]         81ms  verified S0={"prior_balance":0} -> S1={"prior_balance":-4500} -> S2={"prior_balance":0} (COMPENSATED)
CLIENT_RETRY_DEDUP               PASS                   76ms  retry deduped (step_seq=1, S1==S1_retry={"prior_balance":-4500}, restored S2={"prior_balance":0})
MID_FORWARD_TIMEOUT_UNKNOWN      PASS                   61ms  dropped response entered UNKNOWN and failed safe (PARTIALLY_COMPENSATED, dlq=1, S2={"prior_balance":-4500})
CONCURRENT_DRIFT_CAS             SKIP                    0ms  no --drift-hook supplied for external state mutation
MID_COMPENSATE_CRASH_RECOVERY    PASS                  144ms  compensation crash recovered safely S0={"prior_balance":-4500} -> S1={"prior_balance":-9000} -> S2={"prior_balance":-4500} (status=COMPENSATED, dlq=0)
GUARD_OR_GATE_BOUNDARY           SKIP                    0ms  no --guard-setup-hook configured to place live target into guard-blocking state
Summary: 4 passed, 0 failed, 0 unverified, 2 skipped (362ms)
```

---

## Architecture

```mermaid
flowchart LR
    subgraph Inputs["Inputs"]
        PR["Developer PR / Prompt / Tool Code"]
        CLI["sagactl CLI (verify / score)"]
        PR --> CLI
    end

    subgraph Exec["Execution & Fault Layer"]
        Target["Target Agent / Tool / MCP Server"]
        Proxy["Manifest Fault Proxy (retries, 504s, auth faults)"]
        State["Real Test State (Postgres / SQLite / HTTP API)"]
        CLI --> Target
        CLI --> Proxy
        Target --> State
        Proxy --> State
    end

    subgraph Verify["Verification Engine"]
        Probes["Probes (--probe & --control-probe)"]
        Diff["S0 -> S1 -> S2 Diff & Compensation Rules"]
        Redact["Secret Redactor (packages/core/redact)"]
        State --> Probes
        Probes --> Diff
        Diff --> Redact
    end

    subgraph Outputs["CI Outputs"]
        Exit["Exit Code (0 pass / 1 error / 2 fail)"]
        Artifacts["JUnit XML / JSON / Leftovers Report"]
        GH["GitHub Actions Check & PR Summary"]
        Redact --> Exit
        Redact --> Artifacts
        Artifacts --> GH
    end
```

- **Inputs:** Pull requests, prompt/model updates, or tool changes trigger `sagactl verify` or `sagactl score` locally or in CI.
- **Execution & Fault Layer:** Sagad runs your real script, agent command, OCS manifest, or MCP Streamable HTTP endpoint (JSON + SSE) against real test or staging state, optionally routing manifest traffic through the fault proxy to inject retries, dropped `504` timeouts, partial failures, and auth revocations.
- **Verification Engine:** `--probe` reads target state and `--control-probe` reads untouched canary state. Sagad evaluates `S0 -> S1 -> S2` diffs and optional `--compensation-rule` predicates (`RESTORED`, `COMPENSATED`, or `LEFT_OVER`), then scrubs secrets with `packages/core/redact`.
- **CI Outputs:** Deterministic exit codes (`0` pass, `1` harness/config/probe error, `2` state failure) plus optional JUnit XML, JSON reports, redacted leftovers reports, and sticky GitHub PR comments.

---

## Core Commands

| Command | Purpose | Modes / Key Flags | Multi-Run CI |
| :--- | :--- | :--- | :--- |
| **`sagactl verify`** | Red-teams write + undo/compensating-entry paths under retries, timeouts, concurrent edits, and auth failures | Script (`--probe`, `--act`, `--undo`), Manifest (`--manifest`), Suite (`--suite`), Chain (`--chain`, breaks a run over several systems [between every two steps](docs/CONFIGURATION.md#multi-step-chains---chain)), MCP (`--mcp-url`, `--action-tool`, `--undo-tool`, `--probe-tool`), `--torture`, `--compensation-rule` | `--runs`, `--reset`, `--reset-after`, `--max-fail-rate` |
| **`sagactl score`** | Grades write-capable agent runs from `0` to `100` against expected state and untouched canary records | `--probe`, `--task`, `--control-probe`, `--expected-diff`, `--ignore-fields`, `--min-score`, `--junit`, `--report-out` | `--runs`, `--reset`, `--reset-after`, `--max-fail-rate` |

---

## Quickstart

### Step 1 — Install

**Go (installs `sagactl` from the latest release tag):**

```bash
go install github.com/ArulSrivastva/Sagad/cmd/sagactl@v0.3.1
```

**Prebuilt binaries:** Download from [GitHub Releases](https://github.com/ArulSrivastva/Sagad/releases/latest).

**Docker / GHCR:**

```bash
docker pull ghcr.io/arulsrivastva/sagad:v0.3.1
```

**Python SDK (optional, for the `@undoable` helper and client):**

```bash
pip install sagad
```

### Step 2 — Run the Zero-Setup Demo

```bash
sagactl demo
```

No Docker, API keys, or YAML required. The demo runs an embedded SQLite ledger against an in-process Stripe simulator, first catching a lying `200 OK` undo (`FAIL[LEFT_OVER]`), then verifying a fixed idempotent undo (`PASS[RESTORED]`).

Exit code contract across `sagactl`:
- `0` — All required checks passed (or score met `--min-score` within `--max-fail-rate`).
- `1` — CLI, configuration, transport, or probe error.
- `2` — Verification failure, residual state (`LEFT_OVER`), or canary drift.

### Step 3 — Test Your First Write & Undo Path (`sagactl verify`)

**Script mode (zero YAML — works with Bash, Python, Node, Go, `psql`, or `curl`):**

```bash
sagactl verify \
  --probe ./read.sh \
  --act ./change.sh \
  --undo ./revert.sh \
  --ignore-fields updated_at \
  --torture \
  --leftovers-out reports/leftovers.json
```

**Append-only compensating entries (when `S2 != S0` is valid via an offsetting row):**

```bash
sagactl verify \
  --probe ./read_ledger.sh \
  --act ./post_refund.sh \
  --undo ./reverse_refund.sh \
  --compensation-rule '$.net_balance == 0 && $.has_reversal == true'
```

**Standalone MCP Streamable HTTP mode:**

```bash
sagactl verify \
  --mcp-url https://staging.example.com/mcp \
  --action-tool create_credit \
  --undo-tool revoke_credit \
  --probe-tool get_balance \
  --input sample_input.json
```

### SARIF verification reports

Add `--sarif-out reports/verify.sarif` to `sagactl verify` to write SARIF 2.1.0 alongside the selected stdout format. The file includes failed phases as errors and unverified phases as warnings. Passed and skipped phases produce no findings. Suite targets and repeated trials share one SARIF run, with a report index on each result. Output text is scrubbed through `packages/core/redact` before JSON encoding.

The report flag preserves verification exit codes. Failure to write the report is a command error. Runtime findings have no fabricated source locations, so they do not provide inline source annotations. The output can be consumed by SARIF tooling or uploaded using GitHub's `upload-sarif` action.

### Step 4 — Guard Against Unintended Edits on Prompt/Model PRs (`sagactl score`)

Use `--control-probe` to fail CI if an agent mutates an unrelated canary record during a task, and `--runs` + `--reset` to measure non-deterministic failure rates:

```bash
sagactl score \
  --probe ./read_target.sh \
  --control-probe ./read_canary.sh \
  --task ./run_agent.sh \
  --reset ./reset_fixture.sh \
  --runs 5 \
  --max-fail-rate 0.0 \
  --ignore-fields updated_at \
  --min-score 100 \
  --junit reports/sagad-score.xml \
  --report-out reports/sagad-score.json
```

For either `verify` or `score`, add `--quiet` to show a one-line result and errors on
text output. Add `--verbose` to emit one JSON diagnostic event per phase or trial,
including timing and redacted phase details, on stderr. The flags are mutually
exclusive. JSON, JUnit, and Markdown reports keep their normal stdout/file format;
verbose diagnostics stay on stderr. The CLI passes those diagnostics through
`packages/core/redact` before writing them.

```bash
sagactl verify --manifest manifest.yaml --verbose 2>verify-events.jsonl
sagactl score --probe ./read_target.sh --task ./run_agent.sh --quiet
```

Compare two or more saved score reports, including reports created with `--runs`:

```sh
sagactl score compare model-a.json model-b.json
sagactl score compare model-a.json model-b.json --format json
```

For multi-run reports, pass rate uses all trials, cleanliness averages scored
trials, and latency averages all trials. Canary drift counts trials that
reported control probe drift. For single-run reports it counts control
differences. Output includes scrubbed report filenames and numeric summaries.

### Step 5 — Add to GitHub Actions CI


Matches [`action.yml`](action.yml) inputs directly (all inputs are passed via `env:`):

```yaml
name: Sagad Verify
on: [pull_request]

jobs:
  verify:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
      - uses: ArulSrivastva/Sagad@v0.3.1
        with:
          probe-cmd: ./probe.sh
          act-cmd: ./act.sh
          undo-cmd: ./undo.sh
          control-probe-cmd: ./canary_probe.sh
          ignore-fields: updated_at
          runs: "3"
          reset-cmd: ./reset.sh
          max-fail-rate: "0.0"
          junit-out: reports/sagad-verify.xml
          leftovers-out: reports/leftovers.json
          comment-on-pr: true
          github-token: ${{ secrets.GITHUB_TOKEN }}
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: sagad-reports
          path: reports/
```

`action.yml` also supports OCS manifest mode (`verify-manifest`, `input-file`) and MCP tool-pair mode (`mcp-url`, `action-tool`, `undo-tool`, `probe-tool`).

---

## Examples & Repository Layout

| Path | Description |
| :--- | :--- |
| [`examples/staging-pairing-kit/`](examples/staging-pairing-kit/README.md) | Copy-paste templates to wire `sagactl verify` and `sagactl score` onto a staging agent |
| [`examples/verify-broken-targets/`](examples/verify-broken-targets/README.md) | 10-target Broken Undo Zoo (no-op undo, partial restore, retry double-apply, timeouts, drift, auth swallow) |
| [`examples/quickstart/`](examples/quickstart/) | Minimal quickstart files |
| [`examples/verify-suite/`](examples/verify-suite/) | Multi-API verification suite examples |
| [`examples/audit-postgres-undo/`](examples/audit-postgres-undo/) | Postgres undo audit example |
| [`examples/support-ops-starter/`](examples/support-ops-starter/) | Support operations starter example |
| [`cmd/sagactl/`](cmd/sagactl/) | `sagactl` CLI (`verify`, `score`, `demo`, `validate`, `pr-comment`, `watch`, `runs`, `dlq`, `tool`) |
| [`packages/core/`](packages/core/) | Core Apache-2.0 verifier, runner, ledger, audit chain, policy engine, and secret redactor |
| [`sdks/python/`](sdks/python/README.md) | Zero-dependency Python SDK (`SagadClient` and `@undoable` decorator) |
| [`sdks/typescript/`](sdks/typescript/README.md) | Zero-dependency TypeScript client for Node 22+ |
| [`ROADMAP.md`](ROADMAP.md) | Shipped baseline, `v0.3.3`–`v0.4.0` plans, and frozen scope |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |

---

## Experimental / Secondary Tools

- **`sagad` runtime gateway (pre-1.0, frozen for feature expansion):** Optional fail-closed MCP proxy with SQLite/Postgres ledger, DLQ, TLS 1.3, and `--watch-only` shadow mode. See [`docs/gateway.md`](docs/gateway.md) and [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md).
- **Python SDK (`sdks/python/`):** Thin zero-dependency client and `@undoable(revert=..., probe=...)` decorator that records `IN_FLIGHT` intent before execution and reports redacted leftovers on rollback failure. Active development remains focused on `sagactl` CI verification.
- **TypeScript SDK ([`sdks/typescript/`](sdks/typescript/README.md)):** Zero-dependency client for Node 22+ that repeats a call with the same run id and idempotency key, so a lost answer never writes twice. Build it from source.

---

## Honest Limitations & Security

- **Probed state only:** Verification checks only what your `--probe` and `--control-probe` scripts read. Automatic Postgres/HTTP side-effect capture is **not** built yet; see [`ROADMAP.md`](ROADMAP.md) for exploratory plans.
- **Irreversible external side effects:** Sent emails, webhooks, and settled payouts cannot be rolled back. Sagad surfaces them in redacted leftovers reports rather than reporting `COMPENSATED`.
- **Centralized secret redaction:** All diffs, logs, reports, and leftovers outputs pass through `packages/core/redact` to scrub bearer tokens, API keys, and DSN credentials.
- **Strict exit code contract:** `0` = pass, `1` = CLI/config/transport/probe error, `2` = failed verification, residual state, or canary drift.
- **HTTP CAS TOCTOU window:** Without conditional write headers (`etagPath` + `ifMatchHeader` / HTTP `412`) or Postgres SQL CAS, HTTP `strict_cas` is a read-then-write check.

---

## Contributing & License

Contributions are welcome — especially new Broken Undo Zoo targets, connector manifests, and test improvements.

- Start with [`CONTRIBUTING.md`](CONTRIBUTING.md) and browse [`good first issue`](https://github.com/ArulSrivastva/Sagad/issues?q=is%3Aopen+label%3A%22good+first+issue%22) tickets.
- Community guidelines: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
- Security reporting: [`SECURITY.md`](SECURITY.md).
- License: **Apache License 2.0** ([`LICENSE`](LICENSE)).
