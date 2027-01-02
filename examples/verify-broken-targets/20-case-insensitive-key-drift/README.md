# 20-case-insensitive-key-drift

- **Expected Exit Code:** `2` (broken), `0` (`fixed`)
- **Caught By Phase:** `HAPPY_PATH_ROUNDTRIP`

An agent temporarily renames the mixed-case tag key `ReleaseQA`.

The broken undo converts the saved identifier to lowercase,
restoring `releaseqa` instead of `ReleaseQA`, while reporting success.
This can break case-sensitive references to the original identifier.

The fixed variant records and restores the original key exactly,
without changing its casing.

## Run

```bash
./examples/verify-broken-targets/20-case-insensitive-key-drift/run.sh
./examples/verify-broken-targets/20-case-insensitive-key-drift/run.sh fixed
```

The broken command exits with `2`; the fixed command exits with `0`.
