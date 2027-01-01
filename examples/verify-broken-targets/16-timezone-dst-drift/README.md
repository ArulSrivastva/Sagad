# 16-timezone-dst-drift

- **Expected Exit Code:** `2` (broken), `0` (`fixed`)
- **Caught By Phase:** `HAPPY_PATH_ROUNDTRIP`

An agent postpones a scheduled job by one day, then rolls it back. The job was set for `2026-11-01T06:30:00Z`, which is 01:30 EST on the night New York leaves daylight saving time, so the local clock reads 01:30 twice.

The broken undo saved only the local wall time (`2026-11-01T01:30:00`, no offset). Restoring it picks the first 01:30 (EDT), and the job comes back as `2026-11-01T05:30:00Z`, one hour early, while undo exits `0`.

The fixed variant saves the original instant as RFC 3339 UTC and restores it exactly. Both variants use fixed offsets, so the result does not depend on the host timezone or tzdata.

## Run

```bash
./examples/verify-broken-targets/16-timezone-dst-drift/run.sh         # exit 2
./examples/verify-broken-targets/16-timezone-dst-drift/run.sh fixed   # exit 0
```
