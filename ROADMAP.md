# Sagad Roadmap

Sagad checks that **AI agents and backend write tools can't charge, refund, or write twice when a call times out** — by verifying real state in **PostgreSQL** and **Stripe test mode** rather than fake mock backends.

---

## Focus Now (`v0.3.x` — Retry Safety, Real State & Trustworthy Verdicts)

1. **Lead with retries & real state:** `pytest` `verify_retry` + built-in zero-dependency `postgres_row` and `stripe_balance` readers (`sk_live_` refused by default) so teams get a first real finding in under 10 minutes without writing probe scripts.
2. **Paired positive & negative controls in CI:** Every broken target pattern has a paired correct implementation that **must pass**, including a distinct-value canary record so verdicts stay trustworthy.
3. **Real-world bug discovery:** Run Sagad against 10 popular open-source agent tools using real Postgres and Stripe test accounts, report real timeout/duplicate-write bugs to maintainers, and publish reproducible write-ups.
4. **Multi-run CI reliability:** `--runs`, `--reset`, `--reset-after`, and `--max-fail-rate` across `sagactl verify` and `sagactl score`.

---

## Frozen / Out of Scope (Stop Adding Breadth)

To protect focus and keep verdicts trustworthy, the following areas are **frozen** (bug and security fixes only):

- **New mock-tested SaaS connectors:** Mock tests add maintenance without adding trust. Focus stays on real **PostgreSQL** and **Stripe test mode** sandboxes.
- **`sagad` runtime proxy / gateway expansion:** Maintained for bugs and security fixes only (`docs/gateway.md`).
- **Simulator & manifest drafter expansion:** Frozen until live CI adoption pulls for changes.
- **Commercial / `packages/ee/` scaffolding:** Strictly gated on real CI adoption.

---

## Later (Pull-Gated Only)

Built only after real teams running Sagad weekly in CI validate the need:
- Automatic Postgres/HTTP effect capture (dedicated `sagad_effects` schema with table-level triggers on an isolated test DB — never session-scoped `TEMP` tables).
- Lightweight model-swap retry & cost matrix built directly on `--runs` + `sagactl score`.
- Mutation-plan PR diffs showing newly touched tables or endpoints vs. `main`.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a PR.
