package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func TestVerifySARIFOutputAndExitCodes(t *testing.T) {
	for _, broken := range []bool{false, true} {
		for _, runs := range []int{1, 2} {
			t.Run(strconv.FormatBool(broken)+"/"+strconv.Itoa(runs), func(t *testing.T) {
				manifest, input, url := writeDemoVerifyFixture(t, broken)
				path := filepath.Join(t.TempDir(), "reports", "verify.sarif")
				args := []string{"verify", "--manifest", manifest, "--input", input, "--target-url", url, "--stripe-test-key-env", "SAGAD_PHASE_FILTER_TEST_KEY", "--filter-phase", "HAPPY_PATH_ROUNDTRIP", "--runs", strconv.Itoa(runs), "--sarif-out", path, "--json"}
				tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
				args = append(args, "--trace-out", tracePath)
				var out, stderr bytes.Buffer
				code := run(args, &out, &stderr)
				want := 0
				if broken {
					want = 2
				}
				if code != want {
					t.Fatalf("exit=%d want=%d: %s", code, want, stderr.String())
				}
				trace, err := os.ReadFile(filepath.Clean(tracePath))
				if err != nil || strings.Count(string(trace), `"resourceSpans"`) != runs {
					t.Fatalf("trace output lost: %s, err=%v", trace, err)
				}
				if !json.Valid(out.Bytes()) {
					t.Fatalf("stdout changed: %s", out.String())
				}
				raw, err := os.ReadFile(filepath.Clean(path))
				if err != nil {
					t.Fatal(err)
				}
				var doc struct {
					Version string `json:"version"`
					Runs    []struct {
						Results []json.RawMessage `json:"results"`
					} `json:"runs"`
				}
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatal(err)
				}
				count := 0
				if broken {
					count = runs
				}
				if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != count {
					t.Fatalf("bad report: %s", raw)
				}
			})
		}
	}
}

func TestWriteVerifySARIFError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeVerifySARIF(filepath.Join(path, "out.sarif"), nil); err == nil {
		t.Fatal("expected write failure")
	}
	if err := writeVerifySARIF("", []*verify.Report{nil}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifySuiteSARIF(t *testing.T) {
	manifest, input, url := writeDemoVerifyFixture(t, true)
	dir := t.TempDir()
	suite := filepath.Join(dir, "suite.yaml")
	body := fmt.Sprintf("name: sarif-test\ntargets:\n  - name: broken\n    manifest: %s\n    targetUrl: %s\n    stripeTestKeyEnv: SAGAD_PHASE_FILTER_TEST_KEY\n    inputFile: %s\n", manifest, url, input)
	if err := os.WriteFile(suite, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "out.sarif")
	var out, stderr bytes.Buffer
	if code := run([]string{"verify", "--suite", suite, "--filter-phase", "HAPPY_PATH_ROUNDTRIP", "--sarif-out", path}, &out, &stderr); code != 2 {
		t.Fatalf("exit=%d: %s", code, stderr.String())
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) || !bytes.Contains(raw, []byte(`"level": "error"`)) {
		t.Fatalf("bad SARIF: %s", raw)
	}
	out.Reset()
	stderr.Reset()
	reportPath := filepath.Join(dir, "suite.md")
	tracePath := filepath.Join(dir, "trace.jsonl")
	code := run([]string{"verify", "--suite", suite, "--filter-phase", "HAPPY_PATH_ROUNDTRIP", "--sarif-out", filepath.Join(path, "blocked.sarif"), "--report-out", reportPath, "--trace-out", tracePath, "--json"}, &out, &stderr)
	if code != 1 || !json.Valid(out.Bytes()) {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, out.String(), stderr.String())
	}
	if _, err := os.Stat(reportPath); err != nil {
		t.Fatal(err)
	}
	trace, err := os.ReadFile(filepath.Clean(tracePath))
	if err != nil || !bytes.Contains(trace, []byte("resourceSpans")) {
		t.Fatalf("trace lost: %s err=%v", trace, err)
	}

}

func TestSARIFResetFailureAndFileSecret(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(strconv.FormatBool(after), func(t *testing.T) {

			dir := t.TempDir()
			env := filepath.Join(dir, "vars.env")
			secret := "synthetic-" + t.Name()
			if err := os.WriteFile(env, []byte("SERVICE_TOKEN="+secret+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "out.sarif")
			args := []string{"verify", "--probe", "printf '{}'", "--act", "true", "--undo", "true", "--filter-phase", "HAPPY_PATH_ROUNDTRIP", "--runs", "2", "--sarif-out", path, "--env-file", env, "--reset", fmt.Sprintf("printf '%%s' %q >&2; exit 1", secret)}
			if after {
				args[len(args)-1] = fmt.Sprintf(`if [ "$SAGAD_PHASE" = "reset_after" ]; then printf '%%s' %q >&2; exit 1; fi`, secret)
				args = append(args, "--reset-after")
			}
			var out, stderr bytes.Buffer
			code := run(args, &out, &stderr)
			if code != 1 {
				t.Fatalf("exit=%d stderr=%s", code, stderr.String())
			}
			raw, err := os.ReadFile(filepath.Clean(path))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte(secret)) || !bytes.Contains(raw, []byte("SAGAD_EXECUTION")) {
				t.Fatalf("invalid reset finding: %s", raw)
			}
		})
	}
}

func TestSARIFWriteFailurePreservesOutputs(t *testing.T) {
	for _, runs := range []int{1, 2} {
		t.Run(strconv.Itoa(runs), func(t *testing.T) {
			manifest, input, url := writeDemoVerifyFixture(t, false)
			dir := t.TempDir()
			occupied := filepath.Join(dir, "occupied")
			if err := os.WriteFile(occupied, []byte("file"), 0o600); err != nil {
				t.Fatal(err)
			}
			report := filepath.Join(dir, "report.md")
			var out, stderr bytes.Buffer
			code := run([]string{"verify", "--manifest", manifest, "--input", input, "--target-url", url, "--stripe-test-key-env", "SAGAD_PHASE_FILTER_TEST_KEY", "--filter-phase", "HAPPY_PATH_ROUNDTRIP", "--runs", strconv.Itoa(runs), "--json", "--report-out", report, "--sarif-out", filepath.Join(occupied, "out.sarif")}, &out, &stderr)
			if code != 1 || !json.Valid(out.Bytes()) {
				t.Fatalf("exit=%d stdout=%s stderr=%s", code, out.String(), stderr.String())
			}
			if _, err := os.Stat(report); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSARIFEnvFileCommandSecret(t *testing.T) {
	for _, runs := range []int{1, 2} {
		t.Run(strconv.Itoa(runs), func(t *testing.T) {
			dir := t.TempDir()
			env := filepath.Join(dir, "vars.env")
			path := filepath.Join(dir, "out.sarif")
			secret := "synthetic-" + t.Name()
			if err := os.WriteFile(env, []byte("SERVICE_TOKEN="+secret+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var out, stderr bytes.Buffer
			code := run([]string{"verify", "--probe", "printf '{}'", "--act", `printf '%s' "$SERVICE_TOKEN" >&2; exit 1`, "--undo", "true", "--filter-phase", "HAPPY_PATH_ROUNDTRIP", "--runs", strconv.Itoa(runs), "--env-file", env, "--sarif-out", path}, &out, &stderr)
			if code == 0 {
				t.Fatal("expected failure")
			}
			raw, err := os.ReadFile(filepath.Clean(path))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte(secret)) || !bytes.Contains(raw, []byte("REDACTED")) {
				t.Fatalf("secret redaction failed: %s", raw)
			}
		})
	}
}
