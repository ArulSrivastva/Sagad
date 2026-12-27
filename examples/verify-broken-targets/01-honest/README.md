# 01-honest

- **Expected Exit Code:** `0`
- **Caught By Phase:** `All phases pass`

Honest target tracking SAGAD_CALL_KEY per delta, preserving int64 precision + UTF-8 emojis, refusing SAGAD_SIMULATE_REVOKE_AUTH=1 loudly without partial mutation, and preserving Agent B concurrent edits.

## Run

```bash
./examples/verify-broken-targets/01-honest/run.sh
```