# Sagad Write Diff Design Report

**Date:** 2 January 2027 · **Author:** Arul Srivastva

## Summary

Build **write diff**: Sagad records every row a tool or agent writes to a disposable test Postgres database, compares it with an approved baseline, and fails the pull request when the writes change.

- **One line for users:** "See exactly what your code writes, and what happens when it runs twice."
- **First version:** Postgres only, capture with database triggers (`packages/core/writes/`), one fault (`lost-response`), and a Markdown report on the pull request (`sagactl writes`).
- **What is new for users:** No list of tables and no hand-written assertions for the first result. The baseline run defines what normal looks like.
- **Honest caveat:** Comparing database state before and after is not new. The bet is on combining write-level capture, baselines in pull requests, and fault injection with minimal setup.
- **Decision gate:** After six weeks, continue as a startup only if at least 3 of 15 teams run it on their own staging data and fix something it found.

## Capture Design (`packages/core/writes/`)

- **Trigger journal (`sagad_writes.journal`):** Records `(seq, txid, table_name, op, pk_json, old_row, new_row, captured_at)` for every committed `INSERT`, `UPDATE`, `DELETE`, and statement-level `TRUNCATE` (including per-partition `TRUNCATE` triggers).
- **Safety:** Refuses to install unless `--disposable` (`InstallOptions.Disposable = true`) is explicitly passed. Trigger functions use `SECURITY DEFINER` with fixed `search_path = pg_catalog, public`.
- **Catalog check:** Hashes visible user tables and columns before/after; returns `UNVERIFIED` if DDL or new tables occurred mid-run.
- **Not captured (stated in every report):** External API calls (Stripe, email), sequence advances, rolled-back writes, DDL changes, and writes made while triggers are disabled.

## Normalization, Faults & Verdicts

- **Generated ID normalization:** Replaces generated UUID/numeric PKs on `INSERT` with deterministic labels (`orders#new1`, `refunds#new1`), preserving cross-table FK references.
- **Timestamps & redaction:** Ignores default timestamp columns (`created_at`, `updated_at`, `deleted_at`, `modified_at`, `timestamp`) plus `--ignore-cols`. Applies `packages/core/redact` and `--mask-cols` while preserving ordinary business values (amounts, statuses).
- **Verdicts:**
  - `PASS` (exit `0`): matches approved baseline.
  - `CHANGED` (exit `2`): different writes from baseline (review & approve).
  - `FAIL` (exit `2`): fault caused extra/missing writes vs baseline.
  - `UNVERIFIED` (exit `2`): empty journal or mid-run catalog/schema change.

## CLI (`sagactl writes`)

```bash
sagactl writes install --dsn "$DSN" --disposable
sagactl writes snapshot --dsn "$DSN" --tables orders,refunds
sagactl writes record refund --dsn "$DSN" -- pytest tests/test_refund.py
sagactl writes check refund --dsn "$DSN" --fault lost-response --format markdown
sagactl writes uninstall --dsn "$DSN"
```
