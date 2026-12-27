# 03-partial-restore

- **Expected Exit Code:** `2`
- **Caught By Phase:** `HAPPY_PATH_ROUNDTRIP`

Broken undo reverses only 50% of the mutation while exiting 0 cleanly.

## Run

```bash
./examples/verify-broken-targets/03-partial-restore/run.sh
```