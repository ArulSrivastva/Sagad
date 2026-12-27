# 10-unicode-precision-corrupt

- **Expected Exit Code:** `2`
- **Caught By Phase:** `ODD_INPUTS_AND_CHAINS`

Broken target coerces >2^53 ints via float64 (9007199254740993 -> 9007199254740992) and corrupts UTF-8 emoji text.

## Run

```bash
./examples/verify-broken-targets/10-unicode-precision-corrupt/run.sh
```