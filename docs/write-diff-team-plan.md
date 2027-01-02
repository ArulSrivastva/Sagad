# Sagad Write Diff — 10-Developer Ownership & Execution Plan

Pure engineering execution plan building and hardening **Sagad Write Diff** on top of PR #229.
*(For an 8-engineer team, merge Dev 7 into Dev 6 and Dev 10 into Dev 8.)*

## Ownership Map (Zero File Collisions)

| Dev | Lane | Owned Paths (Exclusive Write Zone) | Must NOT Touch |
| :--- | :--- | :--- | :--- |
| **Dev 1** | Postgres Trigger Engine | `packages/core/writes/journal.go`, `postgres_integration_test.go` | `normalize.go`, `cmd/sagactl/` |
| **Dev 2** | Normalizer & Baseline Diff | `packages/core/writes/normalize.go`, `baseline.go`, `normalize_test.go` | `journal.go`, `sdks/` |
| **Dev 3** | Snapshot Fallback Mode | `packages/core/verify/pgsnapshot/`, `packages/core/writes/snapshot_mode.go` | `journal.go`, `action.yml` |
| **Dev 4** | Fault Injection & Verdicts | `packages/core/writes/faults.go`, `packages/core/verify/fault_proxy.go` | `journal.go`, `sdks/` |
| **Dev 5** | Multi-Run & Fast DB Reset | `packages/core/writes/multirun.go`, `packages/core/writes/reset.go` | `normalize.go`, `action.yml` |
| **Dev 6** | Python SDK & pytest Plugin | `sdks/python/src/sagad/writes.py`, `pytest_plugin.py`, `readers.py` | `packages/core/`, `sdks/typescript/` |
| **Dev 7** | TypeScript / Node SDK | `sdks/typescript/` | `packages/core/`, `sdks/python/` |
| **Dev 8** | CLI UX, Action & Lint Green | `cmd/sagactl/writes.go`, `writes_test.go`, `action.yml`, `scorer.go` | `packages/core/writes/journal.go` |
| **Dev 9** | Real-World Postgres Fixtures | `examples/writes-benchmarks/`, `examples/support-agent-demos/` | `packages/core/`, `cmd/sagactl/` |
| **Dev 10** | CI Pipeline & HTTP Write Spy | `.github/workflows/ci.yml`, `packages/core/writes/http_journal.go` | `cmd/sagad/`, `sdks/` |

## Team Execution Rules
- **Frozen paths stay frozen:** Nobody touches `cmd/sagad/` or adds `packages/ee/` imports.
- **Contract freeze on Day 1:** Devs 1, 2, 3, 4, and 8 agree on `packages/core/writes/types.go` first.
- **Atomic PRs (300–600 lines max):** Failing red-team test first, diff strictly inside owned paths, 1 peer review before squash-merge.
- **Week 1:** Dev 8 clears lint + merges `types.go` contract; Devs 1, 2, 4, and 6 land core hardening PRs; Dev 9 lands messy Postgres benchmark fixture.
- **Week 2:** Devs 3, 5, 7, and 10 land snapshot mode, multi-run reset, TS SDK, and HTTP write spy; run full Dev 9 benchmark suite across every mode before tagging.
