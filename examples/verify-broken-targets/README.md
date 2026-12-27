# Broken-Undo Benchmark Suite (`examples/verify-broken-targets/`)

Six self-contained, zero-dependency targets demonstrating what `sagactl verify --probe / --act / --undo` catches:

| Directory | Behavior | Expected Exit Code |
| :--- | :--- | :--- |
| `honest/` | Tracks `SAGAD_CALL_KEY`, truly reverts, idempotent undo | `0` (`PASS`) |
| `lying-noop-undo/` | Exits `0` on undo while leaving balance untouched | `2` (`FAIL`) |
| `partial-restore/` | Reverts only half the delta while exiting `0` | `2` (`FAIL`) |
| `double-apply-retry/` | Ignores `SAGAD_CALL_KEY` and doubles mutation on retry | `2` (`FAIL`) |
| `non-idempotent-undo/` | Subtracts again when undo is replayed | `2` (`FAIL`) |
| `timeout-after-write/` | Commits mutation to state, then exits non-zero / times out | `2` (`FAIL`) |

## Quick Run (Any OS)

```bash
go build -o /tmp/verify-target ./examples/verify-broken-targets/target

# Passes (exit 0) -- ignores volatile updated_at timestamp
sagactl verify \
  --probe "/tmp/verify-target -mode=honest -state=/tmp/s.json -op=probe" \
  --act   "/tmp/verify-target -mode=honest -state=/tmp/s.json -op=act" \
  --undo  "/tmp/verify-target -mode=honest -state=/tmp/s.json -op=undo" \
  --ignore-fields updated_at

# Fails (exit 2) -- catches lying no-op undo
sagactl verify \
  --probe "/tmp/verify-target -mode=lying-noop-undo -state=/tmp/s2.json -op=probe" \
  --act   "/tmp/verify-target -mode=lying-noop-undo -state=/tmp/s2.json -op=act" \
  --undo  "/tmp/verify-target -mode=lying-noop-undo -state=/tmp/s2.json -op=undo" \
  --ignore-fields updated_at
```
