# Whitespace trim drift

A note starts as `"  Call the customer back on Monday.\n"`, with two leading spaces and a trailing newline. The action replaces the text. Broken undo trims the saved text before restoring it, so the spaces and the newline are lost. The `HAPPY_PATH_ROUNDTRIP` phase reports the first difference at `$.text`.

Fixed undo restores the exact bytes of the prior text. Both modes first check that the note is still what this call wrote, and refuse the undo if it is not.

The runner builds the local `main.go` and `sagactl`, then runs `sagactl verify --torture` with a temporary state file. The probe prints the text as a JSON string, so `verify` keeps the whitespace when it compares states. The target uses `SAGAD_CALL_KEY` to deduplicate retries and uses the supplied `note` as the new text for odd-input checks.

Run from this directory on Unix or in Git Bash on Windows.

| Command | Expected exit code |
| --- | --- |
| `bash run.sh` | `2` |
| `bash run.sh fixed` | `0` |
