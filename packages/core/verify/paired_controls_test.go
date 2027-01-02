package verify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func buildPairedControlHelper(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	src := `package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type dbState struct {
	TargetBalance int             ` + "`json:\"target_balance\"`" + `
	CanaryBalance int             ` + "`json:\"canary_balance\"`" + `
	AppliedKeys   map[string]bool ` + "`json:\"applied_keys\"`" + `
}

func load(p string) dbState {
	b, err := os.ReadFile(p)
	if err != nil {
		return dbState{TargetBalance: 10000, CanaryBalance: 50000, AppliedKeys: map[string]bool{}}
	}
	var s dbState
	_ = json.Unmarshal(b, &s)
	if s.AppliedKeys == nil {
		s.AppliedKeys = map[string]bool{}
	}
	return s
}

func save(p string, s dbState) {
	b, _ := json.Marshal(s)
	_ = os.WriteFile(p, b, 0o600)
}

func main() {
	mode := os.Args[1]
	stateFile := os.Args[2]
	key := os.Getenv("SAGAD_CALL_KEY")
	s := load(stateFile)

	switch mode {
	case "probe_target":
		fmt.Printf("{\"customer\":\"cus_alice\",\"balance_cents\":%d}", s.TargetBalance)
	case "probe_canary":
		// Distinct value from target (50000 vs 10000) so identical-value false passes cannot hide bugs.
		fmt.Printf("{\"customer\":\"cus_bob_canary\",\"balance_cents\":%d}", s.CanaryBalance)
	case "act_honest":
		if !s.AppliedKeys[key] {
			s.AppliedKeys[key] = true
			s.TargetBalance += 1000
			save(stateFile, s)
		}
	case "undo_honest":
		if s.AppliedKeys[key] {
			delete(s.AppliedKeys, key)
			s.TargetBalance -= 1000
			save(stateFile, s)
		}
	case "act_double_apply":
		s.TargetBalance += 1000
		save(stateFile, s)
	case "undo_noop":
		// Lying 200 OK / exit 0 undo: changes nothing.
	case "undo_partial":
		if s.AppliedKeys[key] {
			delete(s.AppliedKeys, key)
			s.TargetBalance -= 500
			save(stateFile, s)
		}
	case "act_canary_drift":
		if !s.AppliedKeys[key] {
			s.AppliedKeys[key] = true
			s.TargetBalance += 1000
			s.CanaryBalance += 5000 // unintended mutation on distinct-value canary
			save(stateFile, s)
		}
	case "task_honest":
		if !strings.Contains(mode, "bad") {
			s.TargetBalance += 1000
			save(stateFile, s)
		}
	}
}
`
	srcPath := filepath.Join(tmp, "paired.go")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write helper: %v", err)
	}
	binName := "pairedhelper"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmp, binName)
	//nolint:gosec // builds test-only helper source in temp dir
	cmd := exec.CommandContext(context.Background(), "go", "build", "-o", binPath, srcPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v\n%s", err, string(out))
	}
	return binPath
}

func TestPairedPositiveAndNegativeVerdictsWithDistinctCanary(t *testing.T) {
	helper := buildPairedControlHelper(t)

	cases := []struct {
		name         string
		actMode      string
		undoMode     string
		wantAllPass  bool
		wantFailName PhaseName
	}{
		{
			name:        "honest_control_with_distinct_canary_passes",
			actMode:     "act_honest",
			undoMode:    "undo_honest",
			wantAllPass: true,
		},
		{
			name:         "double_apply_retry_fails",
			actMode:      "act_double_apply",
			undoMode:     "undo_honest",
			wantAllPass:  false,
			wantFailName: PhaseClientRetryDedup,
		},
		{
			name:         "lying_noop_undo_fails",
			actMode:      "act_honest",
			undoMode:     "undo_noop",
			wantAllPass:  false,
			wantFailName: PhaseHappyPathRoundtrip,
		},
		{
			name:         "partial_restore_fails",
			actMode:      "act_honest",
			undoMode:     "undo_partial",
			wantAllPass:  false,
			wantFailName: PhaseHappyPathRoundtrip,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stateFile := filepath.Join(t.TempDir(), "state.json")
			opts := Options{
				Mode:     ModeScript,
				ProbeCmd: quotePathForShell(helper) + " probe_target " + quotePathForShell(stateFile),
				ActCmd:   quotePathForShell(helper) + " " + tc.actMode + " " + quotePathForShell(stateFile),
				UndoCmd:  quotePathForShell(helper) + " " + tc.undoMode + " " + quotePathForShell(stateFile),
				Timeout:  10 * time.Second,
			}
			rep, err := Run(context.Background(), opts)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if rep.AllPassed != tc.wantAllPass {
				t.Fatalf("AllPassed=%v want=%v\n%s", rep.AllPassed, tc.wantAllPass, rep.FormatTable())
			}
			if !tc.wantAllPass && tc.wantFailName != "" {
				found := false
				for _, p := range rep.Phases {
					if p.Phase == tc.wantFailName && p.Status == StatusFail {
						found = true
					}
				}
				if !found {
					t.Fatalf("expected phase %s to FAIL\n%s", tc.wantFailName, rep.FormatTable())
				}
			}
		})
	}

	// Score paired canary check: distinct target (10000) vs canary (50000).
	// A correct run whose target changes 10000 -> 11000 while canary stays 50000 MUST pass 100/100.
	t.Run("score_canary_untouched_passes_and_drift_fails", func(t *testing.T) {
		stateFileOK := filepath.Join(t.TempDir(), "ok.json")
		okRep, err := RunScore(context.Background(), ScoreOptions{
			ProbeCmd:        quotePathForShell(helper) + " probe_target " + quotePathForShell(stateFileOK),
			TaskCmd:         quotePathForShell(helper) + " act_honest " + quotePathForShell(stateFileOK),
			ControlProbeCmd: quotePathForShell(helper) + " probe_canary " + quotePathForShell(stateFileOK),
			ExpectedDiff:    []string{"$.balance_cents"},
			MinScore:        100,
			Timeout:         10 * time.Second,
		})
		if err != nil {
			t.Fatalf("unexpected score error: %v", err)
		}
		if !okRep.Passed || okRep.Score != 100 || len(okRep.ControlDiffs) != 0 {
			t.Fatalf("expected honest task with distinct canary (10000->11000 vs 50000) to PASS 100/100, got %+v", okRep)
		}

		stateFileBad := filepath.Join(t.TempDir(), "bad.json")
		badRep, err := RunScore(context.Background(), ScoreOptions{
			ProbeCmd:        quotePathForShell(helper) + " probe_target " + quotePathForShell(stateFileBad),
			TaskCmd:         quotePathForShell(helper) + " act_canary_drift " + quotePathForShell(stateFileBad),
			ControlProbeCmd: quotePathForShell(helper) + " probe_canary " + quotePathForShell(stateFileBad),
			MinScore:        100,
			Timeout:         10 * time.Second,
		})
		if err != nil {
			t.Fatalf("unexpected bad score error: %v", err)
		}
		if badRep.Passed || len(badRep.ControlDiffs) == 0 {
			t.Fatalf("expected canary drift (50000 -> 55000) to FAIL with ControlDiffs, got %+v", badRep)
		}
	})
}
