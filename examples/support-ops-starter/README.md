# Customer Support Ops Starter (`store-credit` undo check)

Minimal 3-script example showing how a Customer Support Operations team can verify that an agent's store-credit action and reversal truly restore customer balance without double-applying on retries.

## Prerequisites
- `POSIX sh` (Linux/macOS, or run from Git Bash / WSL on Windows; native `cmd.exe` cannot execute `.sh` scripts directly).
- `sagactl` installed on `PATH`.

## Files
- `probe.sh` — prints current customer store-credit balance as JSON (`{"balance_cents": ...}`).
- `act.sh` — applies a `$45` goodwill credit idempotently keyed by `$SAGAD_CALL_KEY`.
- `undo.sh` — reverses the credit idempotently keyed by `$SAGAD_CALL_KEY`.

## Run Locally

```bash
sagactl verify \
  --probe examples/support-ops-starter/probe.sh \
  --act   examples/support-ops-starter/act.sh \
  --undo  examples/support-ops-starter/undo.sh \
  --ignore-fields updated_at
```

Optionally isolate state files across parallel runs by setting `SUPPORT_OPS_STATE`, `SUPPORT_OPS_KEYS`, and `SUPPORT_OPS_UNDO_KEYS`.

To point this exact pattern at a real database or billing API:
- **PostgreSQL:** replace file I/O with `psql "$DATABASE_URL" -Atc "SELECT json_build_object('balance_cents', balance_cents) FROM wallets WHERE customer_id = '$CUSTOMER_ID'"` and enforce idempotency with a unique `call_key` table constraint.
- **Stripe Sandbox:** use `curl -sS https://api.stripe.com/v1/customers/$CUSTOMER_ID -u "$STRIPE_TEST_KEY:"` in `probe.sh`, and pass `-H "Idempotency-Key: $SAGAD_CALL_KEY"` in `act.sh` / `undo.sh`.
