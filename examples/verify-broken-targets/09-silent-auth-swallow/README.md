# 09-silent-auth-swallow

- **Expected Exit Code:** `2`
- **Caught By Phase:** `MIDFLIGHT_PERMISSION_REVOKE`

Broken undo catches 401/403 under SAGAD_SIMULATE_REVOKE_AUTH=1 and exits 0 without reverting state.

## Run

```bash
./examples/verify-broken-targets/09-silent-auth-swallow/run.sh
```