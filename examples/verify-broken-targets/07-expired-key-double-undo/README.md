# 07-expired-key-double-undo

- **Expected Exit Code:** `2`
- **Caught By Phase:** `LATE_UNDO_REPLAY`

Broken target expires its idempotency cache early so late undo replay with a new key subtracts a second time.

## Run

```bash
./examples/verify-broken-targets/07-expired-key-double-undo/run.sh
```