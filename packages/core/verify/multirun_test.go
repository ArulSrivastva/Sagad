package verify

import (
	"bytes"
	"context"
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildMultiRunHelper(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	src := `package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	mode := ""
	stateFile := ""
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	if len(os.Args) > 2 {
		stateFile = os.Args[2]
	}
	idx := os.Getenv("SAGAD_RUN_INDEX")
	switch mode {
	case "reset":
		_ = os.WriteFile(stateFile, []byte("{\"balance\":0}"), 0o600)
		logFile := stateFile + ".resets"
		prev, _ := os.ReadFile(logFile)
		_ = os.WriteFile(logFile, append(prev, []byte(idx+"\n")...), 0o600)
	case "reset_fail_on_2":
		if idx == "2" {
			fmt.Fprintln(os.Stderr, "reset failed with token="+"sk_"+"live_SUPERSECRET123456")
			os.Exit(1)
		}
		_ = os.WriteFile(stateFile, []byte("{\"balance\":0}"), 0o600)
	case "reset_hang":
		time.Sleep(10 * time.Second)
	case "probe":
		b, err := os.ReadFile(stateFile)
		if err != nil {
			fmt.Print("{\"balance\":0}")
			return
		}
		fmt.Print(strings.TrimSpace(string(b)))
	case "task_flaky":
		// Fail on runs 2 and 4 by leaving dirty balance.
		if idx == "2" || idx == "4" {
			_ = os.WriteFile(stateFile, []byte("{\"balance\":100}"), 0o600)
		}
	case "act_flaky":
		if idx == "2" || idx == "4" {
			_ = os.WriteFile(stateFile, []byte("{\"balance\":200}"), 0o600)
		} else {
			_ = os.WriteFile(stateFile, []byte("{\"balance\":100}"), 0o600)
		}
	case "undo_flaky":
		if idx == "2" || idx == "4" {
			// Lying undo on runs 2 and 4.
			return
		}
		_ = os.WriteFile(stateFile, []byte("{\"balance\":0}"), 0o600)
	default:
		n, _ := strconv.Atoi(idx)
		_ = os.WriteFile(filepath.Clean(stateFile), []byte(fmt.Sprintf("{\"run\":%d}", n)), 0o600)
	}
}
`
	srcPath := filepath.Join(tmp, "helper.go")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write helper.go: %v", err)
	}
	binName := "mrhelper"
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

func quotePathForShell(p string) string {
	if runtime.GOOS == "windows" {
		if !strings.ContainsAny(p, " \t") {
			return p
		}
	}
	return `"` + p + `"`
}

func TestMultiRunOptionsValidationAndWarning(t *testing.T) {
	if err := ValidateMultiRunOptions(0, 0.0); err == nil {
		t.Fatal("expected error for runs=0")
	}
	if err := ValidateMultiRunOptions(-2, 0.0); err == nil {
		t.Fatal("expected error for runs=-2")
	}
	if err := ValidateMultiRunOptions(3, -0.1); err == nil {
		t.Fatal("expected error for negative max-fail-rate")
	}
	if err := ValidateMultiRunOptions(3, 1.1); err == nil {
		t.Fatal("expected error for max-fail-rate > 1.0")
	}

	var warnBuf bytes.Buffer
	rep, err := RunMultiTrials(context.Background(), MultiRunOptions{
		Runs:        2,
		MaxFailRate: 0,
		WarnWriter:  &warnBuf,
		Name:        "warn_test",
	}, func(_ context.Context, runIndex, _ int, _ []string) (TrialSummary, error) {
		return TrialSummary{RunIndex: runIndex, Status: "PASS", DurationMs: 5}, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.ExitCode() != 0 {
		t.Fatalf("expected exit 0, got %d", rep.ExitCode())
	}
	if !strings.Contains(warnBuf.String(), "WARN: --runs > 1 without --reset") {
		t.Fatalf("expected missing --reset warning, got %q", warnBuf.String())
	}
}

func TestMultiRunScoreIntermittentResetAndThresholds(t *testing.T) {
	helper := buildMultiRunHelper(t)
	stateFile := filepath.Join(t.TempDir(), "state.json")
	resetCmd := quotePathForShell(helper) + " reset " + quotePathForShell(stateFile)
	probeCmd := quotePathForShell(helper) + " probe " + quotePathForShell(stateFile)
	taskCmd := quotePathForShell(helper) + " task_flaky " + quotePathForShell(stateFile)

	// max-fail-rate=0.0 -> 2/5 fail (40%) -> FAIL (exit 2)
	repFail, err := RunMultiTrials(context.Background(), MultiRunOptions{
		Runs:        5,
		ResetCmd:    resetCmd,
		MaxFailRate: 0.0,
		Timeout:     10 * time.Second,
		Name:        "score_flaky",
	}, func(ctx context.Context, runIndex, _ int, trialEnv []string) (TrialSummary, error) {
		sr, sErr := RunScore(ctx, ScoreOptions{
			ProbeCmd: probeCmd,
			TaskCmd:  taskCmd,
			MinScore: 100,
			Timeout:  10 * time.Second,
			ExtraEnv: trialEnv,
		})
		if sErr != nil {
			return TrialSummary{RunIndex: runIndex, Status: "ERROR", Diff: sErr.Error()}, sErr
		}
		sc := sr.Score
		status := "PASS"
		var phases []string
		if !sr.Passed {
			status = "FAIL"
			phases = []string{"RESIDUAL_STATE_DRIFT"}
		}
		return TrialSummary{
			RunIndex:     runIndex,
			Status:       status,
			DurationMs:   sr.DurationMs,
			FailedPhases: phases,
			Score:        &sc,
			Diff:         sr.DirtySummary,
		}, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if repFail.FailedRuns != 2 || repFail.PassedRuns != 3 || repFail.ExitCode() != 2 {
		t.Fatalf("expected 2/5 failed exit 2, got %+v (exit %d)", repFail, repFail.ExitCode())
	}
	txt := repFail.FormatText()
	if !strings.Contains(txt, "2/5 runs failed (40.0% fail rate, max allowed 0.0%) -> FAIL") {
		t.Fatalf("unexpected text output:\n%s", txt)
	}

	// Prove --reset ran before EVERY trial 1..5.
	//nolint:gosec // reads test state file in temp dir
	resetsRaw, err := os.ReadFile(stateFile + ".resets")
	if err != nil {
		t.Fatalf("read reset log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(resetsRaw)), "\n")
	if len(lines) != 5 || strings.Join(lines, ",") != "1,2,3,4,5" {
		t.Fatalf("expected resets for 1,2,3,4,5, got %q", lines)
	}

	// max-fail-rate=0.4 -> 2/5 fail (40%) <= 40% -> PASS (exit 0)
	repPass, err := RunMultiTrials(context.Background(), MultiRunOptions{
		Runs:        5,
		ResetCmd:    resetCmd,
		MaxFailRate: 0.4,
		Timeout:     10 * time.Second,
		Name:        "score_flaky_allow",
	}, func(ctx context.Context, runIndex, _ int, trialEnv []string) (TrialSummary, error) {
		sr, sErr := RunScore(ctx, ScoreOptions{
			ProbeCmd: probeCmd,
			TaskCmd:  taskCmd,
			MinScore: 100,
			Timeout:  10 * time.Second,
			ExtraEnv: trialEnv,
		})
		if sErr != nil {
			return TrialSummary{RunIndex: runIndex, Status: "ERROR", Diff: sErr.Error()}, sErr
		}
		sc := sr.Score
		status := "PASS"
		if !sr.Passed {
			status = "FAIL"
		}
		return TrialSummary{RunIndex: runIndex, Status: status, Score: &sc, Diff: sr.DirtySummary}, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if repPass.ExitCode() != 0 || repPass.Verdict != "PASS" {
		t.Fatalf("expected PASS (exit 0) at max-fail-rate=0.4, got %+v", repPass)
	}
}

func TestMultiRunBrokenResetFailsClosedAndRedacts(t *testing.T) {
	helper := buildMultiRunHelper(t)
	stateFile := filepath.Join(t.TempDir(), "state.json")
	resetFailCmd := quotePathForShell(helper) + " reset_fail_on_2 " + quotePathForShell(stateFile)

	called := 0
	_, err := RunMultiTrials(context.Background(), MultiRunOptions{
		Runs:        5,
		ResetCmd:    resetFailCmd,
		MaxFailRate: 1.0,
		Timeout:     10 * time.Second,
		Name:        "broken_reset",
	}, func(_ context.Context, runIndex, _ int, _ []string) (TrialSummary, error) {
		called++
		return TrialSummary{RunIndex: runIndex, Status: "PASS"}, nil
	})
	if err == nil {
		t.Fatal("expected error when --reset fails on trial 2")
	}
	if called != 1 {
		t.Fatalf("expected abort immediately after trial 1 before trial 2 ran, called=%d", called)
	}
	if strings.Contains(err.Error(), "sk_"+"live_SUPERSECRET123456") {
		t.Fatalf("secret leaked in reset error: %v", err)
	}
}

func TestMultiRunResetTimeoutKillsProcessGroup(t *testing.T) {
	helper := buildMultiRunHelper(t)
	stateFile := filepath.Join(t.TempDir(), "state.json")
	resetHangCmd := quotePathForShell(helper) + " reset_hang " + quotePathForShell(stateFile)

	start := time.Now()
	_, err := RunMultiTrials(context.Background(), MultiRunOptions{
		Runs:        2,
		ResetCmd:    resetHangCmd,
		MaxFailRate: 0.0,
		Timeout:     1 * time.Second,
		Name:        "reset_timeout",
	}, func(_ context.Context, runIndex, _ int, _ []string) (TrialSummary, error) {
		return TrialSummary{RunIndex: runIndex, Status: "PASS"}, nil
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error from hanging --reset")
	}
	if elapsed > 6*time.Second {
		t.Fatalf("expected reset timeout to abort promptly (~1s), took %s", elapsed)
	}
}

func TestMultiRunJUnitXMLAndVerifyIntegration(t *testing.T) {
	helper := buildMultiRunHelper(t)
	stateFile := filepath.Join(t.TempDir(), "state.json")
	resetCmd := quotePathForShell(helper) + " reset " + quotePathForShell(stateFile)
	probeCmd := quotePathForShell(helper) + " probe " + quotePathForShell(stateFile)
	actCmd := quotePathForShell(helper) + " act_flaky " + quotePathForShell(stateFile)
	undoCmd := quotePathForShell(helper) + " undo_flaky " + quotePathForShell(stateFile)

	rep, err := RunMultiTrials(context.Background(), MultiRunOptions{
		Runs:        3,
		ResetCmd:    resetCmd,
		MaxFailRate: 0.0,
		Timeout:     10 * time.Second,
		Name:        "verify_junit",
	}, func(ctx context.Context, runIndex, _ int, trialEnv []string) (TrialSummary, error) {
		vr, vErr := Run(ctx, Options{
			Mode:     ModeScript,
			ProbeCmd: probeCmd,
			ActCmd:   actCmd,
			UndoCmd:  undoCmd,
			Timeout:  10 * time.Second,
			ExtraEnv: trialEnv,
		})
		if vErr != nil {
			return TrialSummary{RunIndex: runIndex, Status: "ERROR", Diff: vErr.Error()}, vErr
		}
		var failedPhases []string
		var diff string
		for _, p := range vr.Phases {
			if p.Status == StatusFail {
				failedPhases = append(failedPhases, string(p.Phase))
				if diff == "" {
					diff = p.Detail
				}
			}
		}
		status := "PASS"
		if !vr.AllPassed {
			status = "FAIL"
		}
		return TrialSummary{RunIndex: runIndex, Status: status, FailedPhases: failedPhases, Diff: diff}, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.FailedRuns != 1 || rep.PassedRuns != 2 || rep.ExitCode() != 2 {
		t.Fatalf("expected 1/3 failed (run 2) exit 2, got %+v", rep)
	}

	xb, err := rep.FormatJUnit()
	if err != nil {
		t.Fatalf("FormatJUnit: %v", err)
	}
	var parsed junitTestSuites
	if err := xml.Unmarshal(xb, &parsed); err != nil {
		t.Fatalf("invalid JUnit XML: %v\n%s", err, string(xb))
	}
	if len(parsed.Suites) != 1 || parsed.Suites[0].Tests != 3 || parsed.Suites[0].Failures != 1 {
		t.Fatalf("unexpected JUnit counts: %+v\n%s", parsed, string(xb))
	}
}
