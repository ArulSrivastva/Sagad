# 06-timeout-after-write

- **Expected Exit Code:** `2`
- **Caught By Phase:** `HAPPY_PATH_ROUNDTRIP`

Broken forward action commits state to storage, then drops/crashes simulating timeout-after-write.

## Run

```bash
./examples/verify-broken-targets/06-timeout-after-write/run.sh
```