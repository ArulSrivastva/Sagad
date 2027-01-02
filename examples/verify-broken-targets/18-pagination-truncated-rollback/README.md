# Pagination truncated rollback

A helpdesk holds five tickets with different statuses, and changed rows are listed three to a page. The action closes all five. Broken undo reads the first page of changes, restores those three tickets, ignores the next-page cursor, and reports success. Tickets 4 and 5 stay closed. The `HAPPY_PATH_ROUNDTRIP` phase reports the first difference at `$.tickets[3].status`.

Fixed undo follows the cursor until the last page, then restores every ticket. Both modes first check that each ticket they are about to restore still has the status this call wrote, and refuse the undo without writing if one does not.

The runner builds the local `main.go` and `sagactl`, then runs `sagactl verify --torture` with a temporary state file. The probe reports all five tickets. The target uses `SAGAD_CALL_KEY` to deduplicate retries and uses the supplied `note` as the new status for odd-input checks.

Run from this directory on Unix or in Git Bash on Windows.

| Command | Expected exit code |
| --- | --- |
| `bash run.sh` | `2` |
| `bash run.sh fixed` | `0` |
