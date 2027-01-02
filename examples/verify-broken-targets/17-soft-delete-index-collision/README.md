# Soft delete index collision

A user table has a unique email. The action creates `ada@example.com`. Broken undo only sets `deleted_at`, so the row disappears from the list of live users but keeps the unique key, and nobody can sign up with that address again. The `HAPPY_PATH_ROUNDTRIP` phase reports the first difference at `$.taken_emails`. Later phases that create the same user again fail with `unique violation`.

Fixed undo removes the row this call created, which frees the email. Both modes first check that the row is still live with the email this call wrote, and refuse the undo if it is not.

The runner builds the local `main.go` and `sagactl`, then runs `sagactl verify --torture` with a temporary state file. The probe reports the live users and the emails held by the unique index. The target uses `SAGAD_CALL_KEY` to deduplicate retries and builds the email from the supplied `note` for odd-input checks.

Run from this directory on Unix or in Git Bash on Windows.

| Command | Expected exit code |
| --- | --- |
| `bash run.sh` | `2` |
| `bash run.sh fixed` | `0` |
