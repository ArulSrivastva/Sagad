## Summary
- **Closes Issue:** Fixes #
- **What & Why:** Briefly describe the change, root cause, and why this design handles edge cases safely.

## Checklist
- [ ] Linked to an open issue (or includes a clear reproduction).
- [ ] Red-team / failing test written first (or N/A for docs-only PRs).
- [ ] `make audit` and relevant tests pass (all 6 CI checks green).
- [ ] Secret redaction verified (no raw tokens/headers in logs, errors, or reports).
- [ ] Diff is strictly scoped with no unrelated changes.

## Test Evidence
Paste key `go test -race`, `pytest`, or `sagactl` output below.
