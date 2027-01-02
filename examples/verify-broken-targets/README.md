# Broken-Undo Benchmark Suite (`examples/verify-broken-targets/`)

Self-contained, zero-dependency benchmark targets demonstrating the real-world undo bugs that `sagactl verify --probe / --act / --undo --torture` catches:

| Directory | Failure Mode | Expected Exit Code | Catching Phase |
| :--- | :--- | :---: | :--- |
| `01-honest/` | Delta compensation, idempotent key tracking, exact `int64`/UTF-8, fail-closed `UNDO_PERMISSION_DENIED` | `0` | All pass |
| `02-lying-noop-undo/` | Undo returns `200 OK` / exit `0` while leaving state untouched | `2` | `HAPPY_PATH_ROUNDTRIP` |
| `03-partial-restore/` | Undo reverts only 50% of the mutation while returning exit `0` | `2` | `HAPPY_PATH_ROUNDTRIP` |
| `04-double-apply-retry/` | Act ignores `SAGAD_CALL_KEY` on retry and applies twice | `2` | `CLIENT_RETRY_DEDUP` |
| `05-non-idempotent-undo/` | Undo subtracts again on replay, corrupting baseline negative | `2` | `IDEMPOTENT_UNDO_REPEAT` |
| `06-timeout-after-write/` | Commits mutation before crashing/timing out mid-response | `2` | `HAPPY_PATH_ROUNDTRIP` |
| `07-expired-key-double-undo/` | Cache key TTL expires and late replay subtracts a second time | `2` | `LATE_UNDO_REPLAY` |
| `08-snapshot-clobbers-agent-b/` | Undo blindly restores stale `S0` snapshot, wiping Agent B's concurrent edit | `2` | `CONCURRENT_AGENT_SURVIVAL` |
| `09-silent-auth-swallow/` | Undo swallows HTTP 401/403 and exits `0` leaving un-reverted state | `2` | `MIDFLIGHT_PERMISSION_REVOKE` |
| `10-unicode-precision-corrupt/` | `float64` rounds `9007199254740993` -> `9007199254740992` & corrupts UTF-8 | `2` | `ODD_INPUTS_AND_CHAINS` |
| `16-timezone-dst-drift/` | Undo restores a local time without its UTC offset, moving the instant 1 hour across a DST fall-back (`run.sh fixed` exits `0`) | `2` | `HAPPY_PATH_ROUNDTRIP` |
| `20-case-insensitive-key-drift/` | Undo lowercases a mixed-case identifier (`run.sh fixed` exits `0`) | `2` | `HAPPY_PATH_ROUNDTRIP` |

See [`CONTRIBUTING_TARGETS.md`](CONTRIBUTING_TARGETS.md) to contribute new real-world broken undo targets.

## Quick Run (Any OS)

Run inside Bash/sh (`cmd.exe` users on Windows should replace `/tmp/verify-target` with `%TEMP%\verify-target.exe` and `-state=%TEMP%\s1.json`). Use fresh `-state` file paths between repeated runs of broken targets (`02`..`10`).

```bash
go build -o /tmp/verify-target ./examples/verify-broken-targets/target

# 01-honest: Passes (exit 0) across happy path + retry + replay + odd inputs + concurrent B + auth revoke
sagactl verify \
  --probe "/tmp/verify-target -mode=01-honest -state=/tmp/s1.json -op=probe" \
  --act   "/tmp/verify-target -mode=01-honest -state=/tmp/s1.json -op=act" \
  --undo  "/tmp/verify-target -mode=01-honest -state=/tmp/s1.json -op=undo" \
  --concurrent-act "/tmp/verify-target -mode=01-honest -state=/tmp/s1.json -op=concurrent_act" \
  --ignore-fields updated_at \
  --torture

# 08-snapshot-clobbers-agent-b: Fails (exit 2) catching silent concurrent overwrite
sagactl verify \
  --probe "/tmp/verify-target -mode=08-snapshot-clobbers-agent-b -state=/tmp/s8.json -op=probe" \
  --act   "/tmp/verify-target -mode=08-snapshot-clobbers-agent-b -state=/tmp/s8.json -op=act" \
  --undo  "/tmp/verify-target -mode=08-snapshot-clobbers-agent-b -state=/tmp/s8.json -op=undo" \
  --concurrent-act "/tmp/verify-target -mode=08-snapshot-clobbers-agent-b -state=/tmp/s8.json -op=concurrent_act" \
  --ignore-fields updated_at \
  --torture
```
