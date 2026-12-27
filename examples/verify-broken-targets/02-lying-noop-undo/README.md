# 02-lying-noop-undo

- **Expected Exit Code:** `2`
- **Caught By Phase:** `HAPPY_PATH_ROUNDTRIP`

Broken undo returns exit 0 / 200 OK JSON while leaving mutated balance untouched.

## Run

```bash
./examples/verify-broken-targets/02-lying-noop-undo/run.sh
```