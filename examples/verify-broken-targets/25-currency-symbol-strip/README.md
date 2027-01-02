# Currency symbol strip

A price starts at `12500` minor units in `EUR` (125.00 EUR). The action changes the amount to `15000` and keeps the currency. Broken undo restores only the number, so the currency falls back to `USD`. The amount looks right, but the price is now 125.00 USD. The `HAPPY_PATH_ROUNDTRIP` phase reports the first difference at `$.currency`.

Fixed undo restores the amount and the currency together. Both modes first check that the price is still what this call wrote, and refuse the undo if it is not.

The runner builds the local `main.go` and `sagactl`, then runs `sagactl verify --torture` with a temporary state file. The probe reports the amount and the currency. The target uses `SAGAD_CALL_KEY` to deduplicate retries and uses the supplied `amount` as the new price for odd-input checks.

Run from this directory on Unix or in Git Bash on Windows.

| Command | Expected exit code |
| --- | --- |
| `bash run.sh` | `2` |
| `bash run.sh fixed` | `0` |
