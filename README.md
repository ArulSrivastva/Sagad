# Sagad

**CI tests for AI agents and backend tools that write data.**

[![CI](https://github.com/ArulSrivastva/Sagad/actions/workflows/ci.yml/badge.svg)](https://github.com/ArulSrivastva/Sagad/actions/workflows/ci.yml)
[![Live Sandbox Verify](https://github.com/ArulSrivastva/Sagad/actions/workflows/sandbox-verify.yml/badge.svg)](https://github.com/ArulSrivastva/Sagad/actions/workflows/sandbox-verify.yml)
[![Latest Release](https://img.shields.io/github/v/release/ArulSrivastva/Sagad)](https://github.com/ArulSrivastva/Sagad/releases/latest)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

```text
Sagad Zero-Setup Demo (embedded SQLite ledger + strict in-process Stripe simulator)

[1/2] Testing lying no-op undo (target returns 200 OK without restoring balance)...
PHASE                            STATUS           TIME  DETAIL
HAPPY_PATH_ROUNDTRIP             FAIL[LEFT_OVER]  56ms  target state NOT restored after undo: S0={"prior_balance":0} S1={"prior_balance":-4500} S2={"prior_balance":-4500}
CLIENT_RETRY_DEDUP               FAIL             44ms  dedup rollback leaked state: S0={"prior_balance":-4500} S2={"prior_balance":-9000}
MID_FORWARD_TIMEOUT_UNKNOWN      PASS             39ms  dropped response entered UNKNOWN and failed safe (PARTIALLY_COMPENSATED, dlq=1)
MID_COMPENSATE_CRASH_RECOVERY    FAIL            102ms  target state NOT restored after crash recovery: S0={"prior_balance":-13500} S1={"prior_balance":-18000} S2={"prior_balance":-18000}
Summary: 1 passed, 3 failed, 0 unverified, 2 skipped (241ms)

[2/2] Testing fixed idempotent undo (all 6 fault phases)...
HAPPY_PATH_ROUNDTRIP             PASS[RESTORED]   46ms  verified S0={"prior_balance":0} -> S1={"prior_balance":-4500} -> S2={"prior_balance":0} (COMPENSATED)
CLIENT_RETRY_DEDUP               PASS             46ms  retry deduped (S1==S1_retry={"prior_balance":-4500}, restored S2={"prior_balance":0})
MID_FORWARD_TIMEOUT_UNKNOWN      PASS             43ms  dropped response entered UNKNOWN and failed safe (PARTIALLY_COMPENSATED, dlq=1)
MID_COMPENSATE_CRASH_RECOVERY    PASS             99ms  compensation crash recovered safely S0={"prior_balance":-4500} -> S1={"prior_balance":-9000} -> S2={"prior_balance":-4500}
Summary: 4 passed, 0 failed, 0 unverified, 2 skipped (234ms)
```

---

## Two Core Commands

1. **`sagactl verify`** — Red-team rollback and compensating-entry behavior under retries, dropped timeouts, concurrent edits, and permission revocation.
   ```bash
   sagactl verify --probe ./read.sh --act ./change.sh --undo ./revert.sh --ignore-fields updated_at --torture
   ```
   Accepts append-only compensating reversals when you pass `--compensation-rule '$.net_balance == 0 && $.has_reversal == true'`.
2. **`sagactl score`** — Grade write-capable agent runs against expected state and untouched `--control-probe` canary records on every prompt or model change.
   ```bash
   sagactl score --probe ./read.sh --control-probe ./read_canary.sh --task ./run_agent.sh --min-score 100
   ```

Exit codes: `0` (pass), `2` (invariant failure + optional `--leftovers-out`), `1` (CLI/config/transport error).

---

## 60-Second Quickstart

```bash
go install github.com/ArulSrivastva/Sagad/cmd/sagactl@latest
sagactl demo
```

Wiring onto an existing staging agent? Start from the 15-minute templates in [`examples/staging-pairing-kit/`](examples/staging-pairing-kit/README.md). Exploring failure modes? Browse the 10-target suite in [`examples/verify-broken-targets/`](examples/verify-broken-targets/README.md).

---

## GitHub Actions

```yaml
- uses: ArulSrivastva/Sagad@v0.3.2
  with:
    probe-cmd: ./probe.sh
    act-cmd: ./act.sh
    undo-cmd: ./undo.sh
    control-probe-cmd: ./canary_probe.sh
    ignore-fields: updated_at
    junit-out: reports/sagad-verify.xml
    leftovers-out: reports/leftovers.json
    comment-on-pr: true
    github-token: ${{ secrets.GITHUB_TOKEN }}
```

Also supports OCS manifest mode (`verify-manifest`, `input-file`) and standalone MCP Streamable HTTP mode (`mcp-url`, `action-tool`, `undo-tool`, `probe-tool`). All inputs are passed via `env:`; see [`action.yml`](action.yml).

---

## Additional Pre-1.0 Components

- **Python SDK (`pip install sagad`):** Zero-dependency client and `@undoable(revert=..., probe=...)` decorator that records `IN_FLIGHT` intent before calling your function and rolls back or raises `SagaRollbackError` with a redacted Leftovers Report on post-write exceptions.
- **TypeScript SDK ([`sdks/typescript`](sdks/typescript/README.md)):** Zero-dependency client for Node 22+ that repeats a call with the same run id and idempotency key, so a lost answer never writes twice. Build it from source.
- **`sagad` runtime gateway (frozen for feature expansion):** Optional fail-closed MCP proxy with SQLite/Postgres ledger, DLQ, TLS 1.3, and watch-only shadow mode. See [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) for flags and setup.

---

## Honest Limitations

- **Probed fields only:** Verification checks only what your `--probe` and `--control-probe` scripts return. Automatic database/HTTP side-effect capture does not exist yet.
- **Irreversible actions cannot be undone:** Sent emails, webhooks, and settled payouts cannot be rolled back; Sagad surfaces them in redacted Leftovers Reports rather than claiming `COMPENSATED`.
- **HTTP CAS TOCTOU window:** Without conditional write headers (`etagPath` + `ifMatchHeader` / HTTP `412`) or Postgres SQL CAS, HTTP `strict_cas` is a read-then-write check.
- **Local audit chain vs. host compromise:** Detecting full database replacement requires an external anchor (`--audit-anchor-webhook` or `--audit-anchor-file`).

---

## Project Links

- [`ROADMAP.md`](ROADMAP.md) — Current baseline, `v0.3.3`–`v0.4.0` plans, and frozen scope
- [`CHANGELOG.md`](CHANGELOG.md) — Release history (`v0.1.2` through `v0.3.2`)
- [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) · [`SECURITY.md`](SECURITY.md)
- [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) · [`docs/architecture.md`](docs/architecture.md) · [`docs/ocs-v0.1.md`](docs/ocs-v0.1.md)
- [`assets/README.md`](assets/README.md) — VHS terminal demo tape (`assets/demo.tape`)

Licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE)).
