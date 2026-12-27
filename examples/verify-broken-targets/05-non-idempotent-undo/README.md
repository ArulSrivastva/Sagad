# 05-non-idempotent-undo

- **Expected Exit Code:** `2`
- **Caught By Phase:** `IDEMPOTENT_UNDO_REPEAT`

Broken undo lacks idempotency tracking and subtracts again when replayed.

## Run

```bash
./examples/verify-broken-targets/05-non-idempotent-undo/run.sh
```