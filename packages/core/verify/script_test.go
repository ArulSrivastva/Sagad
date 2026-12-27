package verify

import (
	"context"
	"fmt"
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
