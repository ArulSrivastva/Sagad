package verify

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestScriptModeBrokenTargets(t *testing.T) {
	binName := "verify-target"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	srcDir := filepath.Join("..", "..", "..", "examples", "verify-broken-targets", "target")
	buildCmd := exec.CommandContext(context.Background(), "go", "build", "-o", binPath, srcDir)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build verify-target failed: %v\n%s", err, string(out))
	}

	cases := []struct {
		mode       string
		expectPass bool
		wantPhase  PhaseName
	}{
		{"honest", true, PhaseHappyPathRoundtrip},
		{"lying-noop-undo", false, PhaseHappyPathRoundtrip},
		{"partial-restore", false, PhaseHappyPathRoundtrip},
		{"double-apply-retry", false, PhaseClientRetryDedup},
		{"non-idempotent-undo", false, PhaseIdempotentUndoRepeat},
		{"timeout-after-write", false, PhaseHappyPathRoundtrip},
	}

	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			stateFile := filepath.Join(t.TempDir(), "state.json")
			cmdBase := fmt.Sprintf(`%s -mode=%s -state=%s`, binPath, tc.mode, stateFile)
			rep, err := Run(context.Background(), Options{
				Mode:         ModeScript,
				ProbeCmd:     cmdBase + " -op=probe",
				ActCmd:       cmdBase + " -op=act",
				UndoCmd:      cmdBase + " -op=undo",
				IgnoreFields: []string{"updated_at"},
				SettleMs:     5,
				Timeout:      10 * time.Second,
			})
			if err != nil {
				t.Fatalf("Run error: %v", err)
			}
			t.Logf("\n%s", rep.FormatTable())
			if rep.AllPassed != tc.expectPass {
				t.Fatalf("%s: expected AllPassed=%v, got %v (passed=%d failed=%d)",
					tc.mode, tc.expectPass, rep.AllPassed, rep.Passed, rep.Failed)
			}
			if !tc.expectPass {
				foundFail := false
				for _, p := range rep.Phases {
					if p.Phase == tc.wantPhase && p.Status == StatusFail {
						foundFail = true
						break
					}
				}
				if !foundFail {
					t.Fatalf("%s: expected phase %s to FAIL:\n%s", tc.mode, tc.wantPhase, rep.FormatTable())
				}
			}
		})
	}
}

func TestScriptModeFailsWithoutIgnoreFieldsOnVolatileTimestamp(t *testing.T) {
	binName := "verify-target"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	srcDir := filepath.Join("..", "..", "..", "examples", "verify-broken-targets", "target")
	buildCmd := exec.CommandContext(context.Background(), "go", "build", "-o", binPath, srcDir)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build verify-target failed: %v\n%s", err, string(out))
	}

	stateFile := filepath.Join(t.TempDir(), "state.json")
	cmdBase := fmt.Sprintf(`%s -mode=honest -state=%s`, binPath, stateFile)
	rep, err := Run(context.Background(), Options{
		Mode:     ModeScript,
		ProbeCmd: cmdBase + " -op=probe",
		ActCmd:   cmdBase + " -op=act",
		UndoCmd:  cmdBase + " -op=undo",
		SettleMs: 10,
		Timeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if rep.AllPassed {
		t.Fatalf("expected volatile updated_at mismatch to fail without --ignore-fields:\n%s", rep.FormatTable())
	}
	if !strings.Contains(rep.FormatTable(), "updated_at") {
		t.Fatalf("expected diff to mention updated_at:\n%s", rep.FormatTable())
	}
}

func TestScriptModeControlProbeDetectsDrift(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture test uses POSIX sh")
	}
	dir := t.TempDir()
	workFile := filepath.Join(dir, "work.json")
	ctrlFile := filepath.Join(dir, "ctrl.json")
	writeFixture := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatalf("write fixture %s: %v", path, err)
		}
	}

	// Target (5000) and untouched canary (1000) start with different balances.
	writeFixture(workFile, `{"balance":5000}`)
	writeFixture(ctrlFile, `{"balance":1000}`)

	probeCmd := fmt.Sprintf(`cat %s`, workFile)
	ctrlCmd := fmt.Sprintf(`cat %s`, ctrlFile)
	actCmd := fmt.Sprintf(`printf '{"balance":4500}' > %s`, workFile)
	cleanUndoCmd := fmt.Sprintf(`printf '{"balance":5000}' > %s`, workFile)
	corruptCanaryUndoCmd := fmt.Sprintf(`printf '{"balance":5000}' > %s && printf '{"balance":0}' > %s`, workFile, ctrlFile)

	// 1. Clean undo on different records (5000 vs 1000) MUST PASS (C2 == C0).
	repPass, err := Run(context.Background(), Options{
		Mode:            ModeScript,
		ProbeCmd:        probeCmd,
		ControlProbeCmd: ctrlCmd,
		ActCmd:          actCmd,
		UndoCmd:         cleanUndoCmd,
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run (clean canary) error: %v", err)
	}
	if !repPass.AllPassed {
		t.Fatalf("expected clean undo with differing untouched canary (5000 vs 1000) to PASS:\n%s", repPass.FormatTable())
	}

	// 2. Undo that mutates the canary (1000 -> 0) MUST FAIL with CONTROL_DRIFT.
	writeFixture(workFile, `{"balance":5000}`)
	writeFixture(ctrlFile, `{"balance":1000}`)
	repFail, err := Run(context.Background(), Options{
		Mode:            ModeScript,
		ProbeCmd:        probeCmd,
		ControlProbeCmd: ctrlCmd,
		ActCmd:          actCmd,
		UndoCmd:         corruptCanaryUndoCmd,
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run (drifted canary) error: %v", err)
	}
	if repFail.AllPassed || !strings.Contains(repFail.FormatTable(), "untouched control drifted") {
		t.Fatalf("expected mutated canary (1000 -> 0) to FAIL with control drift:\n%s", repFail.FormatTable())
	}
}
