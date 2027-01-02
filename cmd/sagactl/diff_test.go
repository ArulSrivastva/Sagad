package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

func TestDiffManifestCommand(t *testing.T) {
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "old.yaml")
	safeNewPath := filepath.Join(dir, "safe_new.yaml")
	regressivePath := filepath.Join(dir, "regressive.yaml")

	baseYAML := `apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: demo.charge
  version: "1.0.0"
spec:
  reversibility: reversible
  driver: http
  forward:
    timeoutMs: 5000
    method: POST
    url: https://api.example.com/charge
  compensate:
    timeoutMs: 5000
    method: POST
    url: https://api.example.com/refund
  driftCheck:
    mode: strict_cas
    expression: "a == b"
  audit:
    redactFields:
      - "$.headers.Authorization"
      - "$.body.secret"
`
	safeYAML := strings.Replace(baseYAML, `version: "1.0.0"`, `version: "1.1.0"`, 1) +
		"      - \"$.body.api_key\"\n"

	regressiveYAML := `apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: demo.charge
  version: "2.0.0"
spec:
  reversibility: irreversible
  driver: http
  forward:
    timeoutMs: 5000
    method: POST
    url: https://api.example.com/charge
  driftCheck:
    mode: none
  audit:
    redactFields:
      - "$.headers.Authorization"
`
	for path, body := range map[string]string{
		oldPath:        baseYAML,
		safeNewPath:    safeYAML,
		regressivePath: regressiveYAML,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("safe_diff_exits_0_with_fail_on_regression", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"diff", "--fail-on-regression", oldPath, safeNewPath}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit=%d, want 0; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		if strings.Contains(stdout.String(), "[BREAKING]") {
			t.Fatalf("unexpected [BREAKING] in safe diff:\n%s", stdout.String())
		}
	})

	t.Run("regressive_diff_exits_0_without_flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"diff", oldPath, regressivePath}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit=%d, want 0; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		for _, want := range []string{"[BREAKING]", "spec.compensate", "spec.driftCheck.mode", "spec.audit.redactFields", "spec.reversibility"} {
			if !strings.Contains(stdout.String(), want) {
				t.Fatalf("missing %q in:\n%s", want, stdout.String())
			}
		}
	})

	t.Run("regressive_diff_exits_2_with_fail_on_regression_and_json", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"diff", "--fail-on-regression", "--json", oldPath, regressivePath}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("exit=%d, want 2; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		var parsed ocs.ManifestDiff
		if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
			t.Fatalf("invalid json: %v\n%s", err, stdout.String())
		}
		if !parsed.HasRegressions || len(parsed.Regressions) != 4 {
			t.Fatalf("expected 4 regressions, got %+v", parsed)
		}
	})
}
