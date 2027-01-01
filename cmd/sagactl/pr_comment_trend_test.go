package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cmdTrendPreviousJSON = `{
  "suite_name": "nightly",
  "entries": [
    {
      "name": "stripe-refund",
      "verdict": "FAIL",
      "report": {
        "tool_name": "stripe",
        "phases": [
          {"phase": "HAPPY_PATH_ROUNDTRIP", "status": "FAIL"},
          {"phase": "IDEMPOTENT_UNDO_REPEAT", "status": "PASS"}
        ]
      }
    }
  ],
  "all_passed": false
}`

const cmdTrendCurrentJSON = `{
  "suite_name": "nightly",
  "entries": [
    {
      "name": "stripe-refund",
      "verdict": "FAIL",
      "report": {
        "tool_name": "stripe",
        "phases": [
          {"phase": "HAPPY_PATH_ROUNDTRIP", "status": "PASS"},
          {"phase": "IDEMPOTENT_UNDO_REPEAT", "status": "FAIL"}
        ]
      }
    }
  ],
  "all_passed": false
}`

func writeTrendReport(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func TestPRCommentTrendFlagRendersDelta(t *testing.T) {
	dir := t.TempDir()
	current := writeTrendReport(t, dir, "current.json", cmdTrendCurrentJSON)
	previous := writeTrendReport(t, dir, "previous.json", cmdTrendPreviousJSON)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"pr-comment", "--dry-run",
		"--report-json", current,
		"--previous-report", previous,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"sagad-verify-pr-comment",
		"### Sagad Verify Trend",
		"| stripe-refund | HAPPY_PATH_ROUNDTRIP | FAIL | PASS | newly fixed |",
		"| stripe-refund | IDEMPOTENT_UNDO_REPEAT | PASS | FAIL | newly failing |",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("pr-comment output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "### Sagad Verify Trend\n\n### Sagad Verify Trend") {
		t.Fatalf("trend section rendered twice:\n%s", out)
	}
}

func TestPRCommentReportJSONAloneIsRejected(t *testing.T) {
	dir := t.TempDir()
	current := writeTrendReport(t, dir, "current.json", cmdTrendCurrentJSON)

	var stdout, stderr bytes.Buffer
	code := run([]string{"pr-comment", "--dry-run", "--report-json", current}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected --report-json without --previous-report to fail, stdout = %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "--previous-report") {
		t.Fatalf("error must name the missing flag, got %q", stderr.String())
	}
}

func TestPRCommentNoFlagsRendersFirstRunWithoutTrend(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"pr-comment", "--dry-run"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "sagad-verify-pr-comment") {
		t.Fatalf("first run must still render the sticky comment:\n%s", out)
	}
	if strings.Contains(out, "Sagad Verify Trend") {
		t.Fatalf("first run must not render a trend section:\n%s", out)
	}
}

func TestPRCommentPreviousReportRequiresCurrentReport(t *testing.T) {
	dir := t.TempDir()
	previous := writeTrendReport(t, dir, "previous.json", cmdTrendPreviousJSON)

	var stdout, stderr bytes.Buffer
	code := run([]string{"pr-comment", "--dry-run", "--previous-report", previous}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected --previous-report without --report-json to fail, stdout = %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "--report-json") {
		t.Fatalf("error must name the missing flag, got %q", stderr.String())
	}
}

func TestPRCommentTrendRejectsMalformedPreviousReport(t *testing.T) {
	dir := t.TempDir()
	current := writeTrendReport(t, dir, "current.json", cmdTrendCurrentJSON)
	previous := writeTrendReport(t, dir, "previous.json", "not a report")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"pr-comment", "--dry-run",
		"--report-json", current,
		"--previous-report", previous,
	}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected a malformed previous report to fail, stdout = %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "previous report") {
		t.Fatalf("error must name the previous report, got %q", stderr.String())
	}
}
