# 08-snapshot-clobbers-agent-b

- **Expected Exit Code:** `2`
- **Caught By Phase:** `CONCURRENT_AGENT_SURVIVAL`

Broken undo blindly restores its stale S0 full-object snapshot, silently wiping out concurrent Agent B edits.

## Run

```bash
./examples/verify-broken-targets/08-snapshot-clobbers-agent-b/run.sh
```