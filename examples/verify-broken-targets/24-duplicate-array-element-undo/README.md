# Duplicate array element undo

A ticket starts with labels `["urgent", "review"]`. The action appends another `"urgent"`. Broken undo deletes every `"urgent"`, leaving `["review"]`. The `HAPPY_PATH_ROUNDTRIP` phase reports the first difference at `$.labels[0]`.

Fixed undo records the append index for each call and checks that the inserted label still occupies the tail before removing it. This preserves the original labels and their order.

The runner builds the local `main.go` and `sagactl`, then runs `sagactl verify --torture` with a temporary state file. The probe reports only the labels. The target uses `SAGAD_CALL_KEY` to deduplicate retries and uses the supplied `note` as the label for odd-input checks.

Run from this directory on Unix or in Git Bash on Windows.

| Command | Expected exit code |
| --- | --- |
| `bash run.sh` | `2` |
| `bash run.sh fixed` | `0` |
