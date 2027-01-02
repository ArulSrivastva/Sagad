package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func TestVerboseVerifyLogsRedactedStructuredPhases(t *testing.T) {
	t.Setenv("SAGAD_SECRET_LOGGING_TEST", "private-phase-value")
	var output bytes.Buffer
	writeVerboseVerify(&output, &verify.Report{
		Passed: 1, DurationMs: 17,
		Phases: []verify.PhaseResult{{
			Phase: "HTTP_PROBE", Status: verify.StatusPass,
			DurationMs: 17, Detail: "Authorization: secret-header-value private-phase-value",
		}},
	})
	if strings.Contains(output.String(), "secret-header-value") || strings.Contains(output.String(), "private-phase-value") {
		t.Fatalf("verbose output exposed a secret: %q", output.String())
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want phase and summary events, got %q", output.String())
	}
	var phase map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &phase); err != nil {
		t.Fatal(err)
	}
	if phase["event"] != "verify_phase" || phase["duration_ms"] != float64(17) || !strings.Contains(phase["detail"].(string), "[REDACTED]") {
		t.Fatalf("unexpected phase event: %#v", phase)
	}
}

func TestQuietAndVerboseModesAreExclusive(t *testing.T) {
	for _, command := range []string{"verify", "score"} {
		var stdout, stderr bytes.Buffer
		args := []string{command, "--quiet", "--verbose"}
		if command == "score" {
			args = append(args, "--probe", "true", "--task", "true")
		}
		if code := run(args, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "cannot be used together") {
			t.Fatalf("%s accepted conflicting modes: code=%d stderr=%q", command, code, stderr.String())
		}
	}
}

func TestQuietScorePrintsOnlySummary(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"score", "--probe", "printf '{}'", "--task", "true", "--quiet"}, &stdout, &stderr)
	if code != 0 || !strings.HasPrefix(stdout.String(), "score: PASS ") || strings.Contains(stdout.String(), "baseline_state") {
		t.Fatalf("unexpected quiet score: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestVerboseScoreKeepsJSONStdoutReadable(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"score", "--probe", "printf '{}'", "--task", "true", "--format", "json", "--verbose"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("verbose score failed: code=%d stderr=%q", code, stderr.String())
	}
	var report, event map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("score stdout is not one JSON report: %v", err)
	}
	if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &event); err != nil {
		t.Fatalf("score stderr is not a JSON diagnostic: %v", err)
	}
	if event["event"] != "score_summary" || report["passed"] != true {
		t.Fatalf("unexpected output: report=%#v event=%#v", report, event)
	}
}
