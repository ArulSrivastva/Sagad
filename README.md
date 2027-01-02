# Sagad

**Check that your agent can't charge, refund, or write twice when a call times out.**

Sagad verifies what actually changed in a **real staging database (PostgreSQL) or sandbox account (Stripe test mode)** — not fake mock backends — catching duplicate writes on retry, wrong-customer canary mutations, and broken undos in CI.

[![CI](https://github.com/ArulSrivastva/Sagad/actions/workflows/ci.yml/badge.svg)](https://github.com/ArulSrivastva/Sagad/actions/workflows/ci.yml)
[![Live Sandbox Verify](https://github.com/ArulSrivastva/Sagad/actions/workflows/sandbox-verify.yml/badge.svg)](https://github.com/ArulSrivastva/Sagad/actions/workflows/sandbox-verify.yml)
[![Latest Release](https://img.shields.io/github/v/release/ArulSrivastva/Sagad)](https://github.com/ArulSrivastva/Sagad/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/sagad)](https://pypi.org/project/sagad/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

---

## First Finding in 10 Minutes (`pytest` + Built-In Readers)

Install the zero-dependency Python package and test a real write tool against PostgreSQL or Stripe test mode with **no probe scripts**:

```bash
pip install sagad
```

```python
import os
from sagad import postgres_row, stripe_balance

def test_refund_cannot_double_write_on_retry(undo_verifier):
    dsn = os.environ["STAGING_PG_DSN"]
    result = undo_verifier.verify_retry(
        issue_refund,
        customer_id="cus_alice",
        amount_cents=1000,
        idempotency_key="refund-retry-check-1",
        probe=lambda: postgres_row(dsn, "customers", "id", "cus_alice", ["balance_cents"]),
        canary_probe=lambda: postgres_row(dsn, "customers", "id", "cus_bob_canary", ["balance_cents"]),
    )
    assert result.passed
```

For Stripe test mode, swap `probe` for:

```python
probe=lambda: stripe_balance(os.environ["STRIPE_TEST_KEY"], "cus_alice")
```

- `postgres_row` validates table/column identifiers fail-closed and binds values via `%s`.
- `stripe_balance` uses read-only `GET /v1/customers/{id}` and **refuses `sk_live_` keys by default**.
- `verify_retry` reads baseline `S0` (+ distinct canary `C0`), calls your tool, retries with the same `idempotency_key`, and fails if `S1_retry != S1` (duplicate write) or `C1 != C0` (canary drift).

---

## CLI Demo & Core Commands (`sagactl`)

```bash
go install github.com/ArulSrivastva/Sagad/cmd/sagactl@latest
sagactl demo
```

![A broken rollback exits with code 2 and a working rollback passes](docs/assets/demo.gif)

1. **Retry & undo verification (`sagactl verify`):** Test duplicate-write retries, dropped timeouts, concurrent edits, and undo/compensating-entry restoration (`S0 -> S1 -> S2`):
   ```bash
   sagactl verify --probe ./read.sh --act ./change.sh --undo ./revert.sh --runs 5 --reset ./reset.sh --max-fail-rate 0.0
   ```
2. **Canary & state-diff grading (`sagactl score`):** Grade write-capable agent runs against expected state and untouched canary records on every prompt or model change:
   ```bash
   sagactl score --probe ./read.sh --control-probe ./read_canary.sh --task ./run_agent.sh --min-score 100
   ```

Exit codes: `0` (pass), `2` (duplicate write, residual state, or canary drift + optional `--leftovers-out`), `1` (CLI/config/transport error).

---

### SARIF verification reports

Add `--sarif-out reports/verify.sarif` to `sagactl verify` to write SARIF 2.1.0 alongside the selected stdout format. The file includes failed phases as errors and unverified phases as warnings. Passed and skipped phases produce no findings. Suite targets and repeated trials share one SARIF run, with a report index on each result. Output text is scrubbed through `packages/core/redact` before JSON encoding.

The report flag preserves verification exit codes. Failure to write the report is a command error. Runtime findings have no fabricated source locations, so they do not provide inline source annotations. The output can be consumed by SARIF tooling. These locationless runtime findings are not displayed by GitHub Code Scanning; uploading this report with `upload-sarif` does not create alerts.

## Add to GitHub Actions

```yaml
- uses: ArulSrivastva/Sagad@v0.3.2
  with:
    probe-cmd: ./probe.sh
    act-cmd: ./act.sh
    undo-cmd: ./undo.sh
    control-probe-cmd: ./canary_probe.sh
    runs: "3"
    reset-cmd: ./reset.sh
    max-fail-rate: "0.0"
    junit-out: reports/sagad-verify.xml
    leftovers-out: reports/leftovers.json
```

All inputs are passed via `env:`. See [`action.yml`](action.yml) and [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) for all flags (`--chain`, `--suite`, `--compensation-rule`, `--quiet`, `--verbose`, `score compare`).

---

## Current Focus & Scope Freeze

Sagad is focused narrowly on **real-state retry safety and undo verification for PostgreSQL and Stripe test mode**:
- **Active:** `pytest` plugin + built-in readers, `sagactl verify`, `sagactl score`, paired honest/broken CI controls with distinct-value canaries, and live sandbox proof (`sandbox-verify.yml`).
- **Frozen (no new feature PRs):** Additional mock-tested SaaS connectors, `sagad` runtime gateway/proxy, simulator, and drafter. Existing files remain compiling and maintained for bug/security fixes only.

---

## Honest Limitations

- **Probed state only:** Checks only what your readers (`postgres_row`, `stripe_balance`) or `--probe` / `--control-probe` scripts return.
- **Irreversible side effects:** Sent emails, webhooks, and settled payouts cannot be undone; Sagad surfaces them in redacted leftovers reports.
- **Centralized secret redaction:** All diffs, errors, and reports pass through `packages/core/redact` / `sagad.redact`.
- **HTTP CAS window:** Without conditional write headers (`If-Match` / HTTP `412`) or Postgres SQL CAS, HTTP `strict_cas` is a read-then-write check.

---

## Links & Contributing

- [`examples/staging-pairing-kit/`](examples/staging-pairing-kit/README.md) · [`examples/verify-broken-targets/`](examples/verify-broken-targets/README.md)
- [`ROADMAP.md`](ROADMAP.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) · [`docs/gateway.md`](docs/gateway.md)
- [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) · [`SECURITY.md`](SECURITY.md)
- Browse [`good first issue`](https://github.com/ArulSrivastva/Sagad/issues?q=is%3Aopen+label%3A%22good+first+issue%22) tickets.

Licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE)).
