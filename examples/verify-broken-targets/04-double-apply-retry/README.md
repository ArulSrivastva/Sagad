# 04-double-apply-retry

- **Expected Exit Code:** `2`
- **Caught By Phase:** `CLIENT_RETRY_DEDUP`

Broken forward action ignores SAGAD_CALL_KEY on retry and double-applies the mutation.

## Run

```bash
./examples/verify-broken-targets/04-double-apply-retry/run.sh
```