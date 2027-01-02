# Float rounding cent leak

A balance starts at `1999` cents ($19.99). The action charges a `500` cent fee, leaving `1499`. Broken undo converts the saved balance to `float64` dollars and back, then truncates:

```text
float64(1999) / 100 * 100 = 1998.9999999999998
int64(1998.9999999999998) = 1998
```

The balance comes back 1 cent short while undo exits `0`. The `HAPPY_PATH_ROUNDTRIP` phase reports the first difference at `$.balance_cents`.

The broken run also fails `ODD_INPUTS_AND_CHAINS`. The same bug leaks a cent partway through the chain, so the next undo finds an unexpected balance and refuses with a conflict.

Fixed undo stays in integer cents. Both modes first check that the balance is still what this call wrote, and refuse the undo if it is not.

The runner builds the local `main.go` and `sagactl`, then runs `sagactl verify --torture` with a temporary state file. The probe reports the balance in cents. The target uses `SAGAD_CALL_KEY` to deduplicate retries and uses the supplied `amount` as the fee for odd-input checks.

Run from this directory on Unix or in Git Bash on Windows.

| Command | Expected exit code |
| --- | --- |
| `bash run.sh` | `2` |
| `bash run.sh fixed` | `0` |
