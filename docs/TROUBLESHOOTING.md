# Troubleshooting Sagad

This guide covers common failures from `sagactl verify` and `sagactl score`. Start by capturing the command output and, when needed, a JSON or JUnit report.

For command options and examples, see [Configuration](CONFIGURATION.md).

## Understanding Sagad exit codes

`sagactl` returns:

| Exit code | Meaning | Common causes |
| --- | --- | --- |
| `0` | The execution succeeded. | All required verify checks passed, or the score met `--min-score` within the configured multi-run threshold. |
| `1` | A CLI, configuration, input, reset, transport, or probe/runtime error occurred. | Missing or conflicting flags, invalid run settings, unreadable files or environment files, reset failure, score baseline/post-task probe failure, transport error, or invalid manifest input. Script-mode verify probe failures are reported as failed verify phases and ordinarily exit `2`. |
| `2` | A verification or scoring check failed. | Residual state remained after undo, a control/canary probe drifted, a fault phase failed or was unverified, or the score fell below `--min-score` or the allowed failure rate was exceeded. |

Use the report rather than treating every failing command as a code `2` check failure:

```bash
sagactl verify --help
sagactl score --help
echo $?
```

For machine-readable output, use `verify --json` or `score --format json`. `verify --report-out` writes a Markdown report, while `score --report-out` writes a JSON cleanliness report. JUnit output uses `verify --junit-out` or `score --junit`.

- Exit `1` usually means Sagad could not complete a valid run.
- Exit `2` means Sagad completed the run and found a state or scoring failure.
- In multi-run mode, infra/reset/probe errors return `1`; exceedances of the configured fail threshold return `2`.

## Troubleshooting `sagactl verify`

### Verify exits with code `1`

Check for:

- Missing script mode inputs. Script mode requires `--probe`, `--act`, and `--undo`.
- `--chain` combined with a single-tool flag such as `--probe`, `--manifest`, `--mcp-url`, or `--target-url`.
- `--repeat-undo` with a suite, chain, manifest, or MCP mode; it is supported only in script mode.
- `--env-file` outside script mode.
- `--fault-proxy-upstream` outside script mode.
- `--concurrency` with anything other than `--suite`, or a value below `1`.
- Invalid `--runs`, `--max-fail-rate`, `--repeat-undo`, or other mode-specific values.
- An unreadable manifest, suite, chain, input, or environment file.
- A required PostgreSQL DSN, such as `--postgres-dsn`, that was not supplied.
- A reset command or post-sweep reset that failed.

Run the command with its report flags and inspect the error printed to stderr:

```bash
sagactl verify \
  --probe ./ci/probe.sh \
  --act ./ci/act.sh \
  --undo ./ci/undo.sh \
  --junit-out reports/sagad-verify.xml \
  --leftovers-out reports/sagad-leftovers.json \
  --verbose
```

If `--runs` is greater than `1`, provide `--reset` for a reproducible fixture and use `--reset-after` only when cleanup should occur after the final trial:

```bash
sagactl verify \
  --probe ./ci/probe.sh \
  --act ./ci/act.sh \
  --undo ./ci/undo.sh \
  --runs 3 \
  --reset ./ci/reset_fixture.sh \
  --reset-after \
  --max-fail-rate 0.0
```

Without `--reset`, repeated verify trials warn that the target should already start from a clean state for every trial.

### Verify exits with code `2`

Inspect the verify table or JSON report for phases marked `FAIL` or `UNVERIFIED`.

Common check failures include:

- Baseline probe `S0`, post-action probe `S1`, or post-undo probe `S2` did not produce the expected state.
- The forward action did not change the probed state.
- The undo command failed or did not restore `S0`.
- A compensation rule was invalid or not satisfied.
- A control probe changed after the action and undo.
- A fault phase left residual state or could not demonstrate the expected behavior.

Use `--leftovers-out` to save the residual-state report:

```bash
sagactl verify \
  --probe ./ci/probe.sh \
  --act ./ci/act.sh \
  --undo ./ci/undo.sh \
  --control-probe ./ci/control_probe.sh \
  --leftovers-out reports/sagad-leftovers.json \
  --junit-out reports/sagad-verify.xml
```

Verify may also be run from a manifest or suite. Start with the failing manifest or suite entry, validate it, and use the report detail rather than changing the CLI command blindly:

```bash
sagactl validate ./ocs/my-tool.yaml
sagactl verify --manifest ./ocs/my-tool.yaml --junit-out reports/sagad-verify.xml
sagactl verify --suite ./verify-suite.yaml --junit-out reports/sagad-verify.xml
```

Use `--settle-ms` when an API is eventually consistent and needs time between action/undo and probes.

Use `--filter-phase` or `--skip-phase` only to narrow diagnosis or intentionally omit selected checks. Their names must be supported phase names, and `--filter-phase` and `--skip-phase` can be repeated or comma-separated.

## Troubleshooting `sagactl score`

### Score exits with code `1`

Code `1` normally means the scorer could not execute a valid run. Common causes include:

- Missing required `--probe` or `--task`.
- Invalid `--runs` or `--max-fail-rate`.
- An unreadable `--env-file`, `--expected-diff` JSON file, report destination, or JUnit destination.
- A baseline or post-task probe command failed.
- A control-probe command failed.
- A reset command failed before or after a trial.
- The task or probe exceeded `--timeout`.

Repair probe and control commands first; then rerun with the score JSON and verbose diagnostics:

```bash
sagactl score \
  --probe ./ci/read_target.sh \
  --control-probe ./ci/read_canary.sh \
  --task ./ci/run_agent.sh \
  --reset ./ci/reset_fixture.sh \
  --runs 3 \
  --max-fail-rate 0.0 \
  --min-score 100 \
  --format json \
  --report-out reports/sagad-score.json \
  --junit reports/sagad-score.xml \
  --verbose
```

The task command itself is not converted into a code `1` infrastructure error after the post-task probe completes. If the task errors but the sandbox returns clean and no diffs remain, the score may remain clean and pass `--min-score`; inspect `task_error` in the JSON report and `--verbose` output before assuming the task succeeded.

### Score exits with code `2`

A score check fails when the final score is below `--min-score`, unintended residual diffs remain, control diffs remain, or a multi-run fail threshold is exceeded.

Inspect:

- `residual_diffs`: changes between the baseline probe and post-task probe.
- `control_diffs`: differences between the control probe output and the post-task target state.
- `permitted_paths`: paths declared through `--expected-diff`.
- `dirty_summary`: a redacted summary of the actual drift.
- `task_error`: an error returned by the task command, if present.

Use `--expected-diff` for intended task mutations. It accepts a JSON path array or a path to a JSON file:

```json
["order.status", "order.updated_at"]
```

```bash
sagactl score \
  --probe ./ci/read_target.sh \
  --control-probe ./ci/read_canary.sh \
  --task ./ci/run_agent.sh \
  --expected-diff ./ci/expected-diff.json \
  --ignore-fields updated_at,etag \
  --min-score 100
```

`--ignore-fields` removes named top-level keys or nested dot paths before state comparison. Use it for truly volatile fields; do not ignore fields that are essential to the task or undo contract.

`--min-score` is defined on the `0` to `100` scale. The implementation clamps values below `0` to `0` and values above `100` to `100`; use a value in the documented range in CI configuration.

For multi-run scoring, `--runs` and `--reset` make it explicit whether each trial starts from a clean fixture. `--max-fail-rate` controls the allowed fraction of failed runs. A fail-rate exceedance returns code `2`; a reset or probe error returns code `1`.

## Probe JSON formatting

Probe commands must print only the state snapshot to stdout. There is no fixed field schema: valid JSON objects, arrays, strings, numbers, and text are accepted by the parser. The implementation trims surrounding whitespace, decodes JSON with exact number precision, removes configured ignore paths, and compares canonical JSON.

Valid JSON object example:

```json
{"balance":100,"status":"active","metadata":{"request_id":"req-123"}}
```

If printed by a script, this is valid:

```sh
printf '%s\n' '{"balance":100,"status":"active","metadata":{"request_id":"req-123"}}'
```

Invalid JSON example:

```json
{"balance":100,"status":"active"
```

This example is missing the closing object brace. The parser does not return a dedicated JSON parse error. Instead, malformed or trailing text is retained as raw text, so it can create false `S0 -> S1 -> S2` diffs or invalid comparisons.

Common formatting mistakes:

- Printing a shell prompt, debug log, warning, or Markdown around the JSON.
- Missing braces, brackets, or quoted keys.
- Trailing commas.
- Printing multiple JSON values on separate lines.
- Using Python `repr`, single quotes, or `NaN`/`Infinity` instead of JSON syntax.
- Mixing a JSON snapshot with text from `curl`, `psql`, or another command.

Correct mistakes by testing the exact probe output:

```bash
./ci/probe.sh | python -m json.tool
```

On a system without Python, use a JSON parser or validator available in the project CI image. Make the probe emit a single JSON document and redirect debug output to stderr or a file.

Use `--ignore-fields` for volatile fields. It accepts comma-separated top-level keys, nested dot paths such as `metadata.request_id`, or wildcards such as `items.*.etag`.

## SSRF allowlist and local mock targets

The standard HTTP and MCP drivers block loopback, RFC 1918, link-local, CGNAT, multicast, unspecified, and other non-routable addresses by default. This is a driver configuration, not a guarantee shared by every verification mode.

The opt-in flag `--allow-private-network` is declared by these commands:

- `sagad --allow-private-network` allows private/loopback HTTP and MCP targets for the local daemon.
- `sagactl plan --live-preflight --allow-private-network` allows private/loopback live preflight targets.
- `sagactl draft --allow-private-network` allows private/loopback upstream MCP URLs.
- `sagactl report --notify-webhook <url> --allow-private-network` allows a private or loopback webhook.

It is not declared by `sagactl verify` or `sagactl score`.

Verification constructs its manifest and chain HTTP/MCP drivers with private-network access enabled for disposable local/mock targets. Script-mode verification also executes user scripts directly, so there is no separate `--allow-private-network` flag applied to those scripts. `verify --target-url` can override an HTTP target URL, for example:

```bash
sagactl verify --manifest ./ocs/my-tool.yaml --target-url http://127.0.0.1:8081
```

Keep local services isolated and bound only to the test environment. The verification-specific private-network configuration does not mean the standard protected drivers should be weakened in production.

The `--fault-proxy-upstream` flag is for script-mode fault testing and requires script mode. It is not an SSRF allowlist override.

Common allowlist mistakes:

- Adding `--allow-private-network` to `sagactl verify` or `sagactl score`, where it is not a supported flag.
- Using `--allow-private-network` with a public or production target.
- Assuming hostname allowlisting occurs: the HTTP/MCP dialer checks resolved addresses against blocked ranges.
- Pointing a hostname at loopback or private infrastructure and expecting production protection to remain enabled.
- Using a redirect or DNS change to bypass the SSRF checks.

Keep `--allow-private-network` disabled in production. Use it only for disposable local development, test servers, or Docker Compose mock targets. Prefer a dedicated loopback or private test network and test credentials.

## Debugging `CONTROL_DRIFT`

`CONTROL_DRIFT` has a different meaning in verify and score.

### In `sagactl verify`

Script mode takes `C0` with `--control-probe` before the action, runs the action and undo, then takes `C2` after undo. If `C2` differs from `C0`, verify adds `CONTROL_DRIFT` to the leftovers report and fails the happy-path phase with an exact `c0 -> c2` diff.

Investigate:

```bash
sagactl verify \
  --probe ./ci/probe.sh \
  --act ./ci/act.sh \
  --undo ./ci/undo.sh \
  --control-probe ./ci/control_probe.sh \
  --ignore-fields updated_at,etag \
  --leftovers-out reports/sagad-leftovers.json \
  --junit-out reports/sagad-verify.xml \
  --verbose
```

Common causes:

- `--act` or `--undo` updates every row instead of the selected record.
- The undo script uses the wrong resource ID or a stale filter.
- The control probe and action share a table, sequence, cache, or derived field.
- The control record is genuinely affected by a background job or another concurrent trial.
- Timestamps or ETags differ on the control record without being application state. Ignore only fields that are intentionally volatile.

The control script should read a dedicated, untouched canary record and print the same JSON structure as `--probe`. Verify it independently:

```bash
./ci/control_probe.sh | python -m json.tool
./ci/control_probe.sh
```

### In `sagactl score`

When `--control-probe` is set, `RunScore` captures the target baseline with `--probe`, runs the task, captures the post-task target state with `--probe`, and then runs `--control-probe`. It compares the control-probe output against the post-task target state. It does not capture a pre-task control snapshot, so `control_diffs` are not an independent before/after canary measurement. The resulting differences appear in `control_diffs` and reduce the score; the text report labels them as `Unintended control-probe diffs`.

Read `reports/sagad-score.json` for the exact control diff, then rerun the task against an isolated fixture:

```bash
sagactl score \
  --probe ./ci/read_target.sh \
  --control-probe ./ci/read_canary.sh \
  --task ./ci/run_agent.sh \
  --reset ./ci/reset_fixture.sh \
  --ignore-fields updated_at,etag \
  --expected-diff ./ci/expected-diff.json \
  --format json \
  --report-out reports/sagad-score.json
```

Resolve the task or fixture issue instead of raising `--min-score` only. A separate canary record, narrower update predicates, and a deterministic reset are more reliable fixes.

## Additional debugging tips

- Rerun the failing command directly with `--verbose` to capture redacted diagnostic events.
- Save JUnit and JSON reports outside the shell logs for later comparison.
- Test `--probe`, `--control-probe`, `--act`, `--undo`, `--task`, and `--reset` independently with representative fixture state.
- Ensure scripts are executable and use paths that exist in CI's working directory.
- Redirect script debug output to stderr or a log file; probe stdout must contain only the snapshot.
- Use `--timeout` to expose slow or hanging probes/tasks.
- Use `--reset` and `--reset-after` for repeated trials.
- Start with `--runs 1` while diagnosing a failing fixture, then add repeated runs only after one run is stable.
- Keep secrets in the CI environment or secret provider. Sagad redacts report fields and text summaries, but scripts must avoid printing credentials.
- Review [Configuration](CONFIGURATION.md) for supported verify and score flags and [OCS v0.1](ocs-v0.1.md) for manifest and MCP modes.
