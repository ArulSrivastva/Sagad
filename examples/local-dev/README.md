# Local Development Manifest Validation

Run `validate_manifests.sh` before committing or starting `sagad` to check OCS v0.1 YAML manifests with `sagactl validate`.

No credentials or running gateway are required.

## Usage

```bash
# Validate the default ./compensators directory
./examples/local-dev/validate_manifests.sh

# Validate specific directories or files
./examples/local-dev/validate_manifests.sh ./compensators ./my-manifests/refund.yaml

# Enforce verification stamps on non-read-only manifests
./examples/local-dev/validate_manifests.sh --strict ./compensators

# Emit machine-readable JSON on stdout (clean for jq or scripts)
./examples/local-dev/validate_manifests.sh --json ./compensators

# Point at a locally built binary
SAGACTL_BIN=./bin/sagactl ./examples/local-dev/validate_manifests.sh ./compensators
```

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | All discovered `.yaml` / `.yml` manifests passed validation. |
| `1` | Validation failed (schema/lint error, `--strict` unverified or drifted manifest, or no manifests found). |
| `2` | Invalid flag or missing target path. |
| `127` | `sagactl` binary not found or not executable. |

The script forwards `--strict` and `--json` directly to `sagactl validate` as defined in `cmd/sagactl/main.go`.
