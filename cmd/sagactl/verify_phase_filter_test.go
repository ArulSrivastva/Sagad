package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func writeDemoVerifyFixture(t *testing.T, breakUndo bool) (string, string, string) {
	t.Helper()
	t.Setenv("SAGAD_PHASE_FILTER_TEST_KEY", "demo_sk_local")
	srv := newDemoStripeServer(breakUndo)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	manifestPath, err := writeDemoManifest(dir, "credit.yaml", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(dir, "input.json")
	inputJSON := `{"customer_id":"cus_filter_cli","amount_cents":4500,"currency":"usd","reason":"phase filter test"}`
	if err := os.WriteFile(inputPath, []byte(inputJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	return manifestPath, inputPath, srv.URL
}

func TestVerifyCLIFilterAndSkipPhaseValidationAndExecution(t *testing.T) {
	honestManifest, honestInput, honestURL := writeDemoVerifyFixture(t, false)
	baseArgs := []string{
		"verify",
		"--manifest", honestManifest,
		"--input", honestInput,
		"--target-url", honestURL,
		"--stripe-test-key-env", "SAGAD_PHASE_FILTER_TEST_KEY",
	}

	tests := []struct {
		name           string
		extraArgs      []string
		wantCode       int
		wantPhases     []verify.PhaseName
		wantStderrSubs []string
	}{
		{
			name:       "single filter-phase",
			extraArgs:  []string{"--filter-phase", "HAPPY_PATH_ROUNDTRIP"},
			wantCode:   0,
			wantPhases: []verify.PhaseName{verify.PhaseHappyPathRoundtrip},
		},
		{
			name:       "multiple filter-phase comma-separated",
			extraArgs:  []string{"--filter-phase", "HAPPY_PATH_ROUNDTRIP,CLIENT_RETRY_DEDUP"},
			wantCode:   0,
			wantPhases: []verify.PhaseName{verify.PhaseHappyPathRoundtrip, verify.PhaseClientRetryDedup},
		},
		{
			name:       "multiple filter-phase repeated flags",
			extraArgs:  []string{"--filter-phase", "HAPPY_PATH_ROUNDTRIP", "--filter-phase", "MID_FORWARD_TIMEOUT_UNKNOWN"},
			wantCode:   0,
			wantPhases: []verify.PhaseName{verify.PhaseHappyPathRoundtrip, verify.PhaseMidForwardTimeout},
		},
		{
			name:       "case-insensitive and whitespace-padded filter-phase",
			extraArgs:  []string{"--filter-phase", " happy_path_roundtrip , client_retry_dedup "},
			wantCode:   0,
			wantPhases: []verify.PhaseName{verify.PhaseHappyPathRoundtrip, verify.PhaseClientRetryDedup},
		},
		{
			name:      "single skip-phase",
			extraArgs: []string{"--skip-phase", "CONCURRENT_DRIFT_CAS"},
			wantCode:  0,
			wantPhases: []verify.PhaseName{
				verify.PhaseHappyPathRoundtrip,
				verify.PhaseClientRetryDedup,
				verify.PhaseMidForwardTimeout,
				verify.PhaseMidCompensateRecovery,
				verify.PhaseGuardOrGateBoundary,
			},
		},
		{
			name:      "multiple skip-phase repeated and comma-separated",
			extraArgs: []string{"--skip-phase", "CONCURRENT_DRIFT_CAS,GUARD_OR_GATE_BOUNDARY", "--skip-phase", "MID_COMPENSATE_CRASH_RECOVERY"},
			wantCode:  0,
			wantPhases: []verify.PhaseName{
				verify.PhaseHappyPathRoundtrip,
				verify.PhaseClientRetryDedup,
				verify.PhaseMidForwardTimeout,
			},
		},
		{
			name:       "combine filter-phase and skip-phase",
			extraArgs:  []string{"--filter-phase", "HAPPY_PATH_ROUNDTRIP,CLIENT_RETRY_DEDUP,MID_FORWARD_TIMEOUT_UNKNOWN", "--skip-phase", "CLIENT_RETRY_DEDUP"},
			wantCode:   0,
			wantPhases: []verify.PhaseName{verify.PhaseHappyPathRoundtrip, verify.PhaseMidForwardTimeout},
		},
		{
			name:           "unknown filter-phase exits 1 with valid phases list",
			extraArgs:      []string{"--filter-phase", "NON_EXISTENT_PHASE"},
			wantCode:       1,
			wantStderrSubs: []string{`unknown phase "NON_EXISTENT_PHASE"`, "valid phases:", "HAPPY_PATH_ROUNDTRIP"},
		},
		{
			name:           "unknown skip-phase exits 1 with valid phases list",
			extraArgs:      []string{"--skip-phase", "BOGUS_SKIP"},
			wantCode:       1,
			wantStderrSubs: []string{`unknown phase "BOGUS_SKIP"`, "valid phases:", "GUARD_OR_GATE_BOUNDARY"},
		},
		{
			name:           "empty filter-phase exits 1",
			extraArgs:      []string{"--filter-phase", ""},
			wantCode:       1,
			wantStderrSubs: []string{"empty phase name", "valid phases:"},
		},
		{
			name:           "whitespace-only skip-phase exits 1",
			extraArgs:      []string{"--skip-phase", " , "},
			wantCode:       1,
			wantStderrSubs: []string{"empty phase name", "valid phases:"},
		},
		{
			name:           "conflicting filter and skip leaves zero phases and exits 1",
			extraArgs:      []string{"--filter-phase", "HAPPY_PATH_ROUNDTRIP", "--skip-phase", "HAPPY_PATH_ROUNDTRIP"},
			wantCode:       1,
			wantStderrSubs: []string{"excludes all phases"},
		},
		{
			name:           "stamp cannot be combined with filter-phase",
			extraArgs:      []string{"--stamp", "--filter-phase", "HAPPY_PATH_ROUNDTRIP"},
			wantCode:       1,
			wantStderrSubs: []string{"stamp", "filter-phase"},
		},
		{
			name:           "stamp cannot be combined with skip-phase",
			extraArgs:      []string{"--stamp", "--skip-phase", "CONCURRENT_DRIFT_CAS"},
			wantCode:       1,
			wantStderrSubs: []string{"stamp", "skip-phase"},
		},
		{
			name:           "filter selecting no manifest phases exits 1",
			extraArgs:      []string{"--filter-phase", "IDEMPOTENT_UNDO_REPEAT"},
			wantCode:       1,
			wantStderrSubs: []string{"no runnable phases for manifest mode"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string(nil), baseArgs...), tc.extraArgs...)
			if tc.wantCode == 0 {
				args = append(args, "--json")
			}
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", code, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantCode != 0 {
				for _, sub := range tc.wantStderrSubs {
					if !strings.Contains(stderr.String(), sub) {
						t.Errorf("stderr missing %q:\n%s", sub, stderr.String())
					}
				}
				return
			}
			var rep verify.Report
			if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
				t.Fatalf("unmarshal JSON report: %v\n%s", err, stdout.String())
			}
			if !rep.AllPassed {
				t.Fatalf("expected AllPassed=true, got report:\n%s", stdout.String())
			}
			gotPhases := make([]verify.PhaseName, len(rep.Phases))
			for i, p := range rep.Phases {
				gotPhases[i] = p.Phase
			}
			if !reflect.DeepEqual(gotPhases, tc.wantPhases) {
				t.Fatalf("executed phases = %v, want %v", gotPhases, tc.wantPhases)
			}
		})
	}
}

func TestVerifyCLISkipFailingPhaseAndJUnitOutput(t *testing.T) {
	brokenManifest, brokenInput, brokenURL := writeDemoVerifyFixture(t, true)
	junitPath := filepath.Join(t.TempDir(), "filtered.xml")

	// 1. Running only HAPPY_PATH_ROUNDTRIP on broken undo exits 2 and emits 1-test JUnit XML.
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"verify",
		"--manifest", brokenManifest,
		"--input", brokenInput,
		"--target-url", brokenURL,
		"--stripe-test-key-env", "SAGAD_PHASE_FILTER_TEST_KEY",
		"--filter-phase", "HAPPY_PATH_ROUNDTRIP",
		"--junit-out", junitPath,
	}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 on broken HAPPY_PATH_ROUNDTRIP, got %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "Summary: 0 passed, 1 failed, 0 unverified, 0 skipped") {
		t.Fatalf("unexpected table summary:\n%s", stdout.String())
	}
	rawXML, err := os.ReadFile(filepath.Clean(junitPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(rawXML, new(struct{})); err != nil {
		t.Fatalf("invalid JUnit XML: %v\n%s", err, rawXML)
	}
	if !strings.Contains(string(rawXML), `tests="1" failures="1" skipped="0"`) {
		t.Fatalf("unexpected JUnit XML counts:\n%s", rawXML)
	}

	// 2. Skipping all failing phases on broken target leaves only non-failing phases -> exit 0.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"verify",
		"--manifest", brokenManifest,
		"--input", brokenInput,
		"--target-url", brokenURL,
		"--stripe-test-key-env", "SAGAD_PHASE_FILTER_TEST_KEY",
		"--filter-phase", "GUARD_OR_GATE_BOUNDARY,CONCURRENT_DRIFT_CAS",
		"--junit",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0 when running only skipped/passing phases, got %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), `tests="2" failures="0" skipped="2"`) {
		t.Fatalf("unexpected JUnit stdout:\n%s", stdout.String())
	}
}

func TestVerifyCLIFilterPhaseWithMultiRunAndSuite(t *testing.T) {
	honestManifest, honestInput, honestURL := writeDemoVerifyFixture(t, false)

	// 1. Multi-run (--runs 2) with --filter-phase succeeds cleanly.
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"verify",
		"--manifest", honestManifest,
		"--input", honestInput,
		"--target-url", honestURL,
		"--stripe-test-key-env", "SAGAD_PHASE_FILTER_TEST_KEY",
		"--filter-phase", "HAPPY_PATH_ROUNDTRIP",
		"--runs", "2",
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0 for --runs 2 with --filter-phase, got %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	var mr verify.MultiRunReport
	if err := json.Unmarshal(stdout.Bytes(), &mr); err != nil {
		t.Fatalf("unmarshal MultiRunReport: %v\n%s", err, stdout.String())
	}
	if mr.TotalRuns != 2 || mr.PassedRuns != 2 || mr.Verdict != "PASS" {
		t.Fatalf("unexpected MultiRunReport: %+v", mr)
	}

	// 2. Suite mode with --filter-phase runs only the filtered phase per target.
	suiteDir := t.TempDir()
	suitePath := filepath.Join(suiteDir, "suite.yaml")
	suiteYAML := fmt.Sprintf(`name: filtered-suite
targets:
  - name: credit
    manifest: %s
    targetUrl: %s
    stripeTestKeyEnv: SAGAD_PHASE_FILTER_TEST_KEY
    inputFile: %s
`, honestManifest, honestURL, honestInput)
	if err := os.WriteFile(suitePath, []byte(suiteYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"verify",
		"--suite", suitePath,
		"--filter-phase", "HAPPY_PATH_ROUNDTRIP",
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0 for --suite with --filter-phase, got %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	var sr verify.SuiteReport
	if err := json.Unmarshal(stdout.Bytes(), &sr); err != nil {
		t.Fatalf("unmarshal SuiteReport: %v\n%s", err, stdout.String())
	}
	if !sr.AllPassed || len(sr.Entries) != 1 || sr.Entries[0].Report == nil || len(sr.Entries[0].Report.Phases) != 1 || sr.Entries[0].Report.Phases[0].Phase != verify.PhaseHappyPathRoundtrip {
		t.Fatalf("unexpected filtered SuiteReport:\n%s", stdout.String())
	}
}

func TestVerifyCLIChainRejectsPhaseFilterFlags(t *testing.T) {
	chainPath := writeDemoChain(t, false)
	for _, flag := range []string{"--filter-phase", "--skip-phase"} {
		t.Run(flag, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{"verify", "--chain", chainPath, flag, "HAPPY_PATH_ROUNDTRIP"}, &stdout, &stderr)
			if code != 1 {
				t.Fatalf("expected exit 1, got %d (stderr=%s)", code, stderr.String())
			}
			if !strings.Contains(stderr.String(), "chain") {
				t.Fatalf("expected mutual exclusivity message mentioning chain, got: %s", stderr.String())
			}
		})
	}
}
