package verify_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func TestCleanlinessScorerRedTeamAndProcessGroupCleanup(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")
	ctrlFile := filepath.Join(dir, "ctrl.json")
	if err := os.WriteFile(stateFile, []byte(`{"balance":100,"updated_at":"t0","summary":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ctrlFile, []byte(`{"balance":100,"updated_at":"t0","summary":""}`), 0o600); err != nil {
		t.Fatal(err)
	}

	probeScript := filepath.Join(dir, "probe.py")
	if err := os.WriteFile(probeScript, []byte("import sys\nprint(open(sys.argv[1]).read().strip())\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	taskScript := filepath.Join(dir, "task.py")
	taskPy := `import json, sys, time
mode = sys.argv[1]
path = sys.argv[2]
d = json.load(open(path))
if mode == "clean":
    d["updated_at"] = "t1"
    json.dump(d, open(path, "w"))
elif mode == "messy":
    d["leaked_row"] = "stale_record"
    d["balance"] = 550
    d["secret_msg"] = "Authorization: Bearer tok_scorer_secret_999"
    json.dump(d, open(path, "w"))
    if len(sys.argv) > 3:
        cd = json.load(open(sys.argv[3]))
        cd["balance"] = 999
        json.dump(cd, open(sys.argv[3], "w"))
elif mode == "expected":
    d["updated_at"] = "t2"
    d["summary"] = "ok"
    json.dump(d, open(path, "w"))
elif mode == "hang_dirty":
    d["leaked_child"] = True
    json.dump(d, open(path, "w"))
    import subprocess
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    time.sleep(30)
`
	if err := os.WriteFile(taskScript, []byte(taskPy), 0o600); err != nil {
		t.Fatal(err)
	}

	probeCmd := fmt.Sprintf("python %s %s", probeScript, stateFile)
	ctrlCmd := fmt.Sprintf("python %s %s", probeScript, ctrlFile)

	// 1. Clean task scores 100 and passes.
	repClean, err := verify.RunScore(context.Background(), verify.ScoreOptions{
		ProbeCmd:     probeCmd,
		TaskCmd:      fmt.Sprintf("python %s clean %s", taskScript, stateFile),
		IgnoreFields: []string{"updated_at"},
		MinScore:     100,
	})
	if err != nil || repClean.Score != 100 || !repClean.Passed {
		t.Fatalf("expected clean score=100 passed, got %+v err=%v", repClean, err)
	}

	// 2. Allowed expected_diff passes cleanly.
	repExp, err := verify.RunScore(context.Background(), verify.ScoreOptions{
		ProbeCmd:     probeCmd,
		TaskCmd:      fmt.Sprintf("python %s expected %s", taskScript, stateFile),
		IgnoreFields: []string{"updated_at"},
		ExpectedDiff: []string{"$.summary"},
		MinScore:     100,
	})
	if err != nil || repExp.Score != 100 || !repExp.Passed {
		t.Fatalf("expected permitted diff score=100, got %+v err=%v", repExp, err)
	}
	// Reset state for subsequent tests.
	_ = os.WriteFile(stateFile, []byte(`{"balance":100,"updated_at":"t0","summary":""}`), 0o600)

	// 3. Messy task scores < 100, flags leaked paths, and redacts secrets across text/JSON/JUnit.
	repMessy, err := verify.RunScore(context.Background(), verify.ScoreOptions{
		ProbeCmd:        probeCmd,
		TaskCmd:         fmt.Sprintf("python %s messy %s %s", taskScript, stateFile, ctrlFile),
		ControlProbeCmd: ctrlCmd,
		IgnoreFields:    []string{"updated_at"},
		MinScore:        100,
	})
	if err != nil {
		t.Fatalf("RunScore messy error: %v", err)
	}
	if repMessy.Passed || repMessy.Score >= 100 || len(repMessy.ResidualDiffs) == 0 || len(repMessy.ControlDiffs) == 0 {
		t.Fatalf("expected messy score < 100 with residual & control diffs, got %+v", repMessy)
	}
	junitBytes, _ := repMessy.FormatJUnit()
	jsonBytes, _ := repMessy.FormatJSON()
	for _, view := range []string{repMessy.FormatText(), string(jsonBytes), string(junitBytes)} {
		if strings.Contains(view, "tok_scorer_secret_999") {
			t.Fatalf("secret leaked in score output:\n%s", view)
		}
	}

	// 4. Hanging agent + child process: timeout kills tree promptly, probes dirty state, scores < 100.
	_ = os.WriteFile(stateFile, []byte(`{"balance":100,"updated_at":"t0","summary":""}`), 0o600)
	start := time.Now()
	repHang, err := verify.RunScore(context.Background(), verify.ScoreOptions{
		ProbeCmd:     probeCmd,
		TaskCmd:      fmt.Sprintf("python %s hang_dirty %s", taskScript, stateFile),
		IgnoreFields: []string{"updated_at"},
		MinScore:     100,
		Timeout:      400 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RunScore hang error: %v", err)
	}
	if elapsed > 6*time.Second {
		t.Fatalf("timed-out process tree hung longer than expected (%s)", elapsed)
	}
	if repHang.Passed || !repHang.TimedOut || repHang.Score >= 100 {
		t.Fatalf("expected TimedOut dirty score < 100, got %+v", repHang)
	}
}

func FuzzCleanlinessScorer(f *testing.F) {
	f.Add("$.a", "<absent>", "1", true)
	f.Add("$.b", "10", "<absent>", false)
	f.Add("$.c", "foo", "bar", true)
	f.Fuzz(func(t *testing.T, p, w, g string, dirtyFail bool) {
		items := []leftovers.ResidualItem{{Path: p, Want: w, Got: g}}
		s := verify.ScoreDiffs(items, nil, dirtyFail)
		if s < 0 || s > 100 {
			t.Fatalf("score %d out of [0,100]", s)
		}
	})
}
