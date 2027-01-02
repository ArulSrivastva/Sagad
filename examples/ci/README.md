# Sagad with GitLab CI

This example shows how to run `sagactl verify` and `sagactl score` in GitLab CI and publish both JUnit XML reports in GitLab's test-report interface.

The template contains separate `sagad-verify` and `sagad-score` jobs. Each job runs in the `test` stage, installs the pinned `sagactl` release, creates a `reports/` directory, and retains all generated reports. Using separate jobs allows each Sagad command to run and publish its report independently.

## Usage

Copy `gitlab-ci.yml` to `.gitlab-ci.yml` at the root of the project you want to test, or merge its jobs into an existing GitLab CI configuration.

Replace the example script paths before use:

- Verify: `./ci/probe.sh`, `./ci/act.sh`, and `./ci/undo.sh`
- Score: `./ci/read_target.sh`, `./ci/read_canary.sh`, `./ci/run_agent.sh`, and `./ci/reset_fixture.sh`

These are application-specific scripts that you must provide. GitLab CI does not execute an application script automatically; the script paths are passed to `sagactl`, which runs them in its probe, action, undo, task, control-probe, and reset roles.

The scripts should be executable and produce the state or output expected by the command. Configure application-specific environment variables for them in the project or pipeline environment. Define sensitive values as GitLab CI/CD Variables, preferably protected and masked, and do not commit credentials or secrets to YAML or source control.

## Reports

The verify job writes JUnit XML to `reports/sagad-verify.xml` and optional residual-state JSON to `reports/sagad-leftovers.json`. The score job writes JUnit XML to `reports/sagad-score.xml` and a JSON score report to `reports/sagad-score.json`.

Each job declares:

```yaml
artifacts:
  reports:
    junit:
      - reports/sagad-verify.xml
```

or the corresponding score report path. GitLab uses `artifacts:reports:junit` to show the results in the pipeline test-report interface. `artifacts:when: always` and `artifacts:paths` keep the raw reports available even when a Sagad check fails.

## Exit codes

`sagactl` uses these exit codes:

- `0`: the command succeeded.
- `1`: a CLI or runtime error occurred.
- `2`: the verification or score check failed.

A failing Sagad check exits with code `2` and therefore fails its GitLab job.

## Versioning

The template installs:

```shell
go install github.com/ArulSrivastva/Sagad/cmd/sagactl@v0.3.1
```

The `v0.3.1` release is pinned intentionally for reproducible CI. Update that version deliberately after reviewing the CLI behavior and supported flags for the release you choose.
