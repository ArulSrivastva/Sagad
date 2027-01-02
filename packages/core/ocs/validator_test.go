package ocs_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

func TestValidateValidFixtures(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "valid", "*.yaml"))
	if err != nil {
		t.Fatalf("glob valid fixtures: %v", err)
	}
	if len(files) != 5 {
		t.Fatalf("expected 5 valid fixtures, got %d", len(files))
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			m, errs := ocs.ValidateFile(f)
			if len(errs) > 0 {
				t.Fatalf("expected valid manifest %s, got errors: %v", f, errs)
			}
			if m == nil || m.Metadata.Name == "" {
				t.Fatalf("expected decoded manifest for %s", f)
			}
		})
	}
}

func hasCode(errs []ocs.ValidationError, want string) bool {
	for _, e := range errs {
		if e.Code == want {
			return true
		}
	}
	return false
}

func TestValidateInvalidAndUnsafeManifests(t *testing.T) {
	cases := []struct {
		name     string
		yaml     string
		wantCode string
	}{
		{
			name: "wrong apiVersion",
			yaml: `
apiVersion: ocs.sagad.io/v999
kind: Compensator
metadata:
  name: sample.tool
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  inputSchema: { type: object }
  forward: { timeoutMs: 1000, method: GET, url: "https://example.com" }
`,
			wantCode: ocs.CodeSchemaValidation,
		},
		{
			name: "invalid metadata.name uppercase and spaces",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: "Bad Tool Name"
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  inputSchema: { type: object }
  forward: { timeoutMs: 1000, method: GET, url: "https://example.com" }
`,
			wantCode: ocs.CodeSchemaValidation,
		},
		{
			name: "unknown YAML field rejected",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: sample.tool
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  unexpectedField: true
  inputSchema: { type: object }
  forward: { timeoutMs: 1000, method: GET, url: "https://example.com" }
`,
			wantCode: ocs.CodeUnknownField,
		},
		{
			name: "reversible missing compensate",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: sample.tool
  version: 0.1.0
spec:
  reversibility: reversible
  driver: http
  inputSchema: { type: object }
  preflight: { timeoutMs: 1000, method: GET, url: "https://example.com" }
  forward: { timeoutMs: 1000, method: POST, url: "https://example.com" }
`,
			wantCode: ocs.CodeSchemaValidation,
		},
		{
			name: "reversible missing preflight",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: sample.tool
  version: 0.1.0
spec:
  reversibility: reversible
  driver: http
  inputSchema: { type: object }
  forward: { timeoutMs: 1000, method: POST, url: "https://example.com" }
  compensate: { timeoutMs: 1000, method: POST, url: "https://example.com/undo" }
`,
			wantCode: ocs.CodeSchemaValidation,
		},
		{
			name: "delayed_recall missing recallWindow",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: sample.tool
  version: 0.1.0
spec:
  reversibility: delayed_recall
  driver: http
  inputSchema: { type: object }
  forward: { timeoutMs: 1000, method: POST, url: "https://example.com" }
`,
			wantCode: ocs.CodeSchemaValidation,
		},
		{
			name: "invalid spec.inputSchema",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: sample.tool
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  inputSchema:
    type: not_a_real_type
  forward: { timeoutMs: 1000, method: GET, url: "https://example.com" }
`,
			wantCode: ocs.CodeInvalidInputSchema,
		},
		{
			name: "postgres SQL template interpolation",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: pg.bad
  version: 0.1.0
spec:
  reversibility: read_only
  driver: postgres
  inputSchema: { type: object }
  forward:
    timeoutMs: 1000
    sql: "UPDATE orders SET status = '{{ .input.status }}' WHERE id = $1"
`,
			wantCode: ocs.CodeSQLTemplateInterpolate,
		},
		{
			name: "postgres driver setting url and method",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: pg.mismatch
  version: 0.1.0
spec:
  reversibility: read_only
  driver: postgres
  inputSchema: { type: object }
  forward:
    timeoutMs: 1000
    method: GET
    url: "https://example.com"
`,
			wantCode: ocs.CodeDriverOpMismatch,
		},
		{
			name: "http driver file scheme rejected",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: http.ssrf
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  inputSchema: { type: object }
  forward:
    timeoutMs: 1000
    method: GET
    url: "file:///etc/passwd"
`,
			wantCode: ocs.CodeHTTPURLScheme,
		},
		{
			name: "template calling unauthorized env func",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: tmpl.env
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  inputSchema: { type: object }
  forward:
    timeoutMs: 1000
    method: POST
    url: "https://example.com"
    bodyTemplate: '{{ env "PATH" }}'
`,
			wantCode: ocs.CodeTemplateSandbox,
		},
		{
			name: "template calling forbidden builtin call",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: tmpl.call
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  inputSchema: { type: object }
  forward:
    timeoutMs: 1000
    method: POST
    url: "https://example.com"
    bodyTemplate: '{{ call .secret }}'
`,
			wantCode: ocs.CodeTemplateSandbox,
		},
		{
			name: "template broken syntax",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: tmpl.syntax
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  inputSchema: { type: object }
  forward:
    timeoutMs: 1000
    method: POST
    url: "https://example.com"
    bodyTemplate: '{{ .input.name '
`,
			wantCode: ocs.CodeTemplateSandbox,
		},
		{
			name: "secret header missing redactFields",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: secret.leak
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  inputSchema: { type: object }
  forward:
    timeoutMs: 1000
    method: GET
    url: "https://example.com"
    headers:
      Authorization: "Bearer {{ .secret.value }}"
`,
			wantCode: ocs.CodeSecretRedaction,
		},
		{
			name: "read_only with compensate field",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: readonly.mut
  version: 0.1.0
spec:
  reversibility: read_only
  driver: postgres
  inputSchema: { type: object }
  forward: { timeoutMs: 1000, sql: "SELECT 1" }
  compensate: { timeoutMs: 1000, sql: "DELETE FROM orders WHERE id = $1" }
`,
			wantCode: ocs.CodeReadOnlyMutation,
		},
		{
			name: "retryPolicy maxBackoffMs < baseBackoffMs",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: retry.inv
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  retryPolicy:
    maxAttempts: 3
    baseBackoffMs: 1000
    maxBackoffMs: 200
  inputSchema: { type: object }
  forward: { timeoutMs: 1000, method: GET, url: "https://example.com" }
`,
			wantCode: ocs.CodeRetryBackoffInversion,
		},
		{
			name: "strict_cas postgres compensate missing WHERE",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: pg.nowhere
  version: 0.1.0
spec:
  reversibility: reversible
  driver: postgres
  inputSchema: { type: object }
  preflight: { timeoutMs: 1000, sql: "SELECT status FROM orders WHERE id = $1" }
  forward: { timeoutMs: 1000, sql: "UPDATE orders SET status = $1 WHERE id = $2" }
  compensate: { timeoutMs: 1000, sql: "UPDATE orders SET status = $1" }
  driftCheck:
    mode: strict_cas
`,
			wantCode: ocs.CodeDriftCheckIncomplete,
		},
		{
			name: "shadow forwardValue calling unauthorized env func",
			yaml: `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: shadow.bad
  version: 0.1.0
spec:
  reversibility: read_only
  driver: postgres
  inputSchema: { type: object }
  forward: { timeoutMs: 1000, sql: "SELECT 1" }
  shadow:
    resourceKey: "orders:{{ .input.order_id }}"
    field: "status"
    forwardValue: '{{ env "SECRET" }}'
`,
			wantCode: ocs.CodeTemplateSandbox,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, errs := ocs.ValidateBytes(tc.name+".yaml", []byte(tc.yaml))
			if !hasCode(errs, tc.wantCode) {
				t.Fatalf("expected error code %q, got %v", tc.wantCode, errs)
			}
		})
	}
}

func TestReversibilityGuardValidation(t *testing.T) {
	valid := `apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: guard.valid
  version: 0.1.0
spec:
  reversibility: reversible
  driver: http
  inputSchema:
    type: object
  preflight:
    timeoutMs: 1000
    method: GET
    url: "https://example.com/item"
    extract:
      invoice_finalized: "$.invoice_finalized"
  forward:
    timeoutMs: 1000
    method: POST
    url: "https://example.com/item"
  compensate:
    timeoutMs: 1000
    method: DELETE
    url: "https://example.com/item"
  reversibilityGuard:
    condition: "current.invoice_finalized != true"
    onViolation: route_dlq
    reason: "already finalized"
`
	if _, errs := ocs.ValidateBytes("valid_guard.yaml", []byte(valid)); len(errs) != 0 {
		t.Fatalf("expected valid reversibilityGuard, got %v", errs)
	}

	badCond := strings.Replace(valid, `"current.invoice_finalized != true"`, `"invalid_expr"`, 1)
	if _, errs := ocs.ValidateBytes("bad_cond.yaml", []byte(badCond)); !hasCode(errs, ocs.CodeReversibilityGuard) {
		t.Fatalf("expected %s for invalid condition, got %v", ocs.CodeReversibilityGuard, errs)
	}

	badAction := strings.Replace(valid, "route_dlq", "ignore_silently", 1)
	if _, errs := ocs.ValidateBytes("bad_action.yaml", []byte(badAction)); len(errs) == 0 {
		t.Fatalf("expected validation error for invalid onViolation enum")
	}
}

func TestUndoPreflightAndUndoableUntilValidation(t *testing.T) {
	valid := `apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: order.cancel_window
  version: 0.1.0
spec:
  reversibility: reversible
  driver: http
  inputSchema: { type: object }
  preflight:
    timeoutMs: 1000
    method: GET
    url: "https://example.com/order/{{ .input.id }}"
  forward:
    timeoutMs: 1000
    method: POST
    url: "https://example.com/order/{{ .input.id }}"
  compensate:
    timeoutMs: 1000
    method: DELETE
    url: "https://example.com/order/{{ .input.id }}"
  undo_preflight:
    method: GET
    url: "https://example.com/order/{{ .input.id }}/undo-check"
    expected_status: [200]
    timeout: 2s
    assertions:
      - path: "$.reversible"
        equals: true
  undoable_until:
    max_undo_window: 24h
    state_guards:
      - path: "$.status"
        allowed_values: ["pending", "confirmed"]
        forbidden_values: ["dispatched"]
    remediation_hint: "Issue manual carrier intercept"
`
	if _, errs := ocs.ValidateBytes("valid_runtime_guards.yaml", []byte(valid)); len(errs) != 0 {
		t.Fatalf("expected valid undo_preflight/undoable_until manifest, got %v", errs)
	}

	negWindow := strings.Replace(valid, "max_undo_window: 24h", "max_undo_window: -5m", 1)
	if _, errs := ocs.ValidateBytes("neg_window.yaml", []byte(negWindow)); !hasCode(errs, ocs.CodeUndoableUntilInvalid) {
		t.Fatalf("expected %s on negative max_undo_window, got %v", ocs.CodeUndoableUntilInvalid, errs)
	}

	badWindow := strings.Replace(valid, "max_undo_window: 24h", "max_undo_window: not_a_duration", 1)
	if _, errs := ocs.ValidateBytes("bad_window.yaml", []byte(badWindow)); !hasCode(errs, ocs.CodeUndoableUntilInvalid) {
		t.Fatalf("expected %s on bad max_undo_window, got %v", ocs.CodeUndoableUntilInvalid, errs)
	}
}

func TestValidateMCPStdioCommandArgs(t *testing.T) {
	base := func(forward string) string {
		return `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: stdio.tool
  version: 1.0.0
spec:
  reversibility: reversible
  driver: mcp
  inputSchema:
    type: object
  preflight:
    timeoutMs: 5000
    command: mock-mcp-server
    args: ["--port", "0"]
    toolName: probe
  forward:
` + forward + `
  compensate:
    timeoutMs: 5000
    command: mock-mcp-server
    toolName: undo
`
	}
	valid := base(`    timeoutMs: 5000
    command: mock-mcp-server
    args: ["serve"]
    env:
      API_KEY: "{{ .secret.value }}"
    toolName: act`)
	if _, errs := ocs.ValidateBytes("stdio.yaml", []byte(valid)); len(errs) > 0 {
		t.Fatalf("valid stdio manifest rejected: %v", errs)
	}
	both := base(`    timeoutMs: 5000
    serverUrl: https://example.com/mcp
    command: mock-mcp-server
    toolName: act`)
	if _, errs := ocs.ValidateBytes("both.yaml", []byte(both)); len(errs) == 0 {
		t.Fatal("manifest with both serverUrl and command must be rejected")
	}
	neither := base(`    timeoutMs: 5000
    toolName: act`)
	if _, errs := ocs.ValidateBytes("neither.yaml", []byte(neither)); len(errs) == 0 {
		t.Fatal("mcp manifest with neither serverUrl nor command must be rejected")
	}
	argsOnly := base(`    timeoutMs: 5000
    serverUrl: https://example.com/mcp
    args: ["serve"]
    toolName: act`)
	if _, errs := ocs.ValidateBytes("args.yaml", []byte(argsOnly)); len(errs) == 0 {
		t.Fatal("args without command must be rejected")
	}
}

func TestDriftWarning(t *testing.T) {
	for _, tc := range []struct {
		name, etag, header string
		want               bool
	}{
		{"missing", "", "", true}, {"etag only", "$.etag", "", true}, {"header only", " ", "If-Match", true}, {"complete", "$.etag", "If-Match", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := new(ocs.Manifest)
			m.Spec.Driver = ocs.DriverHTTP
			m.Spec.DriftCheck = &ocs.DriftCheck{Mode: "strict_cas", ETagPath: tc.etag, IfMatchHeader: tc.header}
			if got := ocs.DriftWarning(m); (got != "") != tc.want {
				t.Fatalf("warning=%q", got)
			}
			m.Spec.Driver = ocs.DriverPostgres
			if got := ocs.DriftWarning(m); got != "" {
				t.Fatal(got)
			}
		})
	}
}

func TestTemplateSandboxComparisonAllowlist(t *testing.T) {
	const manifest = `apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: tmpl.compare
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  inputSchema: { type: object }
  forward:
    timeoutMs: 1000
    method: POST
    url: "https://example.com"
    bodyTemplate: '%s'
`
	cases := []struct {
		name, body string
		allowed    bool
	}{
		{"ne", `{{ if ne .input.a "b" }}x{{ end }}`, true},
		{"ne_inside_range", `{{ range $k, $v := .input.a }}{{ if ne $k "b" }}{{ json $v }}{{ end }}{{ end }}`, true},
		{"call_nested_in_ne", `{{ if ne (call .input.a) "b" }}x{{ end }}`, false},
		{"env_nested_in_ne", `{{ if ne (env "PATH") "b" }}x{{ end }}`, false},
		{"index", `{{ index .input.a "b" }}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, errs := ocs.ValidateBytes(tc.name+".yaml", []byte(fmt.Sprintf(manifest, tc.body)))
			if tc.allowed && len(errs) > 0 {
				t.Fatalf("expected manifest to validate, got %v", errs)
			}
			if !tc.allowed && !hasCode(errs, ocs.CodeTemplateSandbox) {
				t.Fatalf("expected %q, got %v", ocs.CodeTemplateSandbox, errs)
			}
		})
	}
}
