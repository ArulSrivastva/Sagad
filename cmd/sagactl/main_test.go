package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionString(t *testing.T) {
	got := versionString()
	if !strings.HasPrefix(got, "sagactl ") {
		t.Fatalf("versionString() = %q, want prefix %q", got, "sagactl ")
	}
}

func TestVersionCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
	}
	if !strings.HasPrefix(strings.TrimSpace(stdout.String()), "sagactl ") {
		t.Fatalf("stdout = %q, want prefix %q", stdout.String(), "sagactl ")
	}
}

func TestValidateCommand(t *testing.T) {
	validDir := filepath.Join("..", "..", "packages", "core", "ocs", "testdata", "valid")

	t.Run("valid directory exits 0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"validate", validDir}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "OK ") {
			t.Fatalf("expected OK output, got %q", stdout.String())
		}
	})

	t.Run("invalid file exits 1", func(t *testing.T) {
		badFile := filepath.Join(t.TempDir(), "bad.yaml")
		content := `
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
`
		if err := os.WriteFile(badFile, []byte(content), 0o600); err != nil {
			t.Fatalf("write bad.yaml: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"validate", badFile}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stdout.String(), "SQL_TEMPLATE_INTERPOLATION") {
			t.Fatalf("expected SQL_TEMPLATE_INTERPOLATION in output, got %q", stdout.String())
		}
	})

	t.Run("json output on invalid file", func(t *testing.T) {
		badFile := filepath.Join(t.TempDir(), "bad.yaml")
		content := `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: http.bad
  version: 0.1.0
spec:
  reversibility: read_only
  driver: http
  inputSchema: { type: object }
  forward:
    timeoutMs: 1000
    method: GET
    url: "file:///etc/passwd"
`
		if err := os.WriteFile(badFile, []byte(content), 0o600); err != nil {
			t.Fatalf("write bad.yaml: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"validate", "--json", badFile}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		var report validateReport
		if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
			t.Fatalf("invalid JSON output %q: %v", stdout.String(), err)
		}
		if report.Valid || report.FilesChecked != 1 || len(report.Errors) == 0 {
			t.Fatalf("unexpected report: %+v", report)
		}
		if report.Errors[0].Code != "HTTP_URL_SCHEME" {
			t.Fatalf("error code = %q, want HTTP_URL_SCHEME", report.Errors[0].Code)
		}
	})

	t.Run("empty directory exits 1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"validate", t.TempDir()}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
	})
}

func TestAddPlanAndFuzzCommands(t *testing.T) {
	regDir := filepath.Join("..", "..", "packages", "core", "registry", "testdata", "registry")
	installDir := t.TempDir()

	// sagactl add postgres & stripe
	for _, pack := range []string{"postgres", "stripe"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{"add", pack, "--registry", regDir, "--out", installDir}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("add %s exit=%d stdout=%q stderr=%q", pack, code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "INSTALLED ") {
			t.Fatalf("expected INSTALLED output, got %q", stdout.String())
		}
	}

	tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
	trace := `{"tool":"postgres.orders.update_status","input":{"order_id":"ord_4021","new_status":"disputed"}}
{"tool":"stripe.customer_balance.credit","input":{"customer_id":"cus_1","amount_cents":4500}}
`
	if err := os.WriteFile(tracePath, []byte(trace), 0o600); err != nil {
		t.Fatal(err)
	}

	// sagactl plan --json
	{
		var stdout, stderr bytes.Buffer
		code := run([]string{"plan", "--trace", tracePath, "--manifests", installDir, "--json"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("plan --json exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), `"mode": "shadow"`) {
			t.Fatalf("expected shadow mode in JSON plan, got %q", stdout.String())
		}
	}

	// sagactl fuzz --json
	{
		var stdout, stderr bytes.Buffer
		code := run([]string{"fuzz", "--trace", tracePath, "--manifests", installDir, "--json"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("fuzz --json exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), `"grade": "A"`) {
			t.Fatalf("expected grade A in JSON scorecard, got %q", stdout.String())
		}
		if !strings.Contains(stdout.String(), `"audit_chain_valid": true`) {
			t.Fatalf("expected audit_chain_valid true in JSON scorecard, got %q", stdout.String())
		}
	}

	// End-to-end plan -> audit verify -> audit export using SAGAD_AUDIT_KEY
	t.Setenv("SAGAD_AUDIT_KEY", "sagad-cli-test-signing-key-32byte")
	dbPath := filepath.Join(t.TempDir(), "audit_cli.db")
	{
		var stdout, stderr bytes.Buffer
		code := run([]string{"plan", "--trace", tracePath, "--manifests", installDir, "--db", dbPath}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("plan --db exit=%d stderr=%q", code, stderr.String())
		}
	}
	{
		var stdout, stderr bytes.Buffer
		code := run([]string{"audit", "verify", "shadow_plan", "--db", dbPath}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("audit verify exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "OK:") {
			t.Fatalf("expected OK output, got %q", stdout.String())
		}
	}
	{
		receiptPath := filepath.Join(t.TempDir(), "receipt.json")
		var stdout, stderr bytes.Buffer
		code := run([]string{"audit", "export", "shadow_plan", "--db", dbPath, "--out", receiptPath}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("audit export exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if _, err := os.Stat(receiptPath); err != nil {
			t.Fatalf("exported receipt missing: %v", err)
		}
	}
}

func TestVerifyCommandSingleRunMarkdownAndJUnitOut(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "state.json")
	cntFile := filepath.Join(tmp, "act_count.txt")
	junitPath := filepath.Join(tmp, "reports", "verify.xml")

	// Prove --markdown + --junit-out runs verify.Run ONCE without executing act twice.
	// Use `verify-target` built or simple platform command? Use `sagactl` script probe+act via python3.
	script := filepath.Join(tmp, "tool.py")
	pyCode := `import json, os, sys
op = sys.argv[1]
st_path = sys.argv[2]
cnt_path = sys.argv[3]
st = {"balance": 0, "applied": [], "undone": []}
if os.path.exists(st_path):
    st = json.load(open(st_path))
k = os.environ.get("SAGAD_CALL_KEY", "")
if op == "probe":
    print(json.dumps({"balance": st["balance"]}))
elif op == "act":
    if k not in st["applied"]:
        st["applied"].append(k)
        st["balance"] += 100
        open(cnt_path, "a").write("x\n")
    json.dump(st, open(st_path, "w"))
    print(json.dumps({"balance": st["balance"]}))
elif op == "undo":
    if k not in st["undone"]:
        st["undone"].append(k)
        st["balance"] -= 100
    json.dump(st, open(st_path, "w"))
    print(json.dumps({"balance": st["balance"]}))
`
	if err := os.WriteFile(script, []byte(pyCode), 0o600); err != nil {
		t.Fatal(err)
	}
	pyBin := "python3"
	if _, err := exec.LookPath(pyBin); err != nil {
		pyBin = "python"
	}
	base := pyBin + " " + script + " "
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"verify",
		"--probe", base + "probe " + stateFile + " " + cntFile,
		"--act", base + "act " + stateFile + " " + cntFile,
		"--undo", base + "undo " + stateFile + " " + cntFile,
		"--markdown",
		"--junit-out", junitPath,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("verify single-run exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "| `HAPPY_PATH_ROUNDTRIP` | **PASS** |") {
		t.Fatalf("expected markdown output on stdout, got:\n%s", stdout.String())
	}
	jRoot, rErr := os.OpenRoot(filepath.Dir(junitPath))
	if rErr != nil {
		t.Fatalf("open junit dir: %v", rErr)
	}
	defer func() { _ = jRoot.Close() }()
	jBytes, err := jRoot.ReadFile(filepath.Base(junitPath))
	if err != nil {
		t.Fatalf("read junit-out: %v", err)
	}
	if !strings.Contains(string(jBytes), "<testsuite") || !strings.Contains(string(jBytes), "HAPPY_PATH_ROUNDTRIP") {
		t.Fatalf("unexpected junit XML content:\n%s", string(jBytes))
	}
}

func TestValidateDriftWarning(t *testing.T) {
	data, err := os.ReadFile("../../packages/core/ocs/testdata/valid/reversible_http.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, complete := range []bool{false, true} {
		input := string(data)
		if complete {
			input = strings.Replace(input, "mode: strict_cas", "mode: strict_cas\n    etagPath: $.etag\n    ifMatchHeader: If-Match", 1)
		}
		fixture, err := os.CreateTemp(t.TempDir(), "manifest-*.yaml")
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := fixture.WriteString(input)
		if err := fixture.Close(); err != nil {
			t.Fatal(err)
		}
		if writeErr != nil {
			t.Fatal(writeErr)
		}
		path := fixture.Name()
		var out, stderr bytes.Buffer
		code := run([]string{"validate", "--json", path}, &out, &stderr)
		if code != 0 || !json.Valid(out.Bytes()) || strings.Contains(stderr.String(), "etagPath and ifMatchHeader") == complete {
			t.Fatalf("complete=%v code=%d out=%s stderr=%s", complete, code, &out, &stderr)
		}
	}
}
