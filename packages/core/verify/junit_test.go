package verify

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestReportFormatJUnit(t *testing.T) {
	r := &Report{
		ToolName: "stripe.customer_balance.credit",
		Mode:     ModeManifest,
		Phases: []PhaseResult{
			{Phase: PhaseHappyPathRoundtrip, Status: StatusPass, DurationMs: 120},
			{Phase: PhaseConcurrentDriftCAS, Status: StatusFail, DurationMs: 80, Detail: "balance drifted"},
			{Phase: PhaseGuardOrGateBoundary, Status: StatusSkip, DurationMs: 0, Detail: "no guard"},
		},
	}
	r.finalize()
	raw, err := r.FormatJUnit()
	if err != nil {
		t.Fatalf("FormatJUnit: %v", err)
	}
	s := string(raw)
	for _, want := range []string{
		`tests="3"`,
		`failures="1"`,
		`skipped="1"`,
		`<testcase name="HAPPY_PATH_ROUNDTRIP"`,
		`<failure message="balance drifted"`,
		`<skipped message="no guard"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in JUnit XML:\n%s", want, s)
		}
	}
	var parsed junitTestSuites
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid JUnit XML: %v", err)
	}
}

func TestReportFormatJUnitAndMarkdownTimingRetries(t *testing.T) {
	cases := []struct {
		name           string
		report         Report
		wantSuiteAttrs []string
		wantCaseAttrs  []string
		wantMarkdown   []string
	}{
		{
			name: "passing_with_retries",
			report: Report{
				ToolName: "stripe.charge",
				Mode:     ModeManifest,
				Phases: []PhaseResult{
					{Phase: PhaseHappyPathRoundtrip, Status: StatusPass, DurationMs: 42, Retries: 0},
					{Phase: PhaseClientRetryDedup, Status: StatusPass, DurationMs: 85, Retries: 1},
				},
			},
			wantSuiteAttrs: []string{`tests="2"`, `failures="0"`, `skipped="0"`, `duration_ms="127"`, `retries="1"`},
			wantCaseAttrs:  []string{`name="HAPPY_PATH_ROUNDTRIP"`, `duration_ms="42"`, `retries="0"`, `name="CLIENT_RETRY_DEDUP"`, `duration_ms="85"`, `retries="1"`},
			wantMarkdown:   []string{"| Phase | Status | Time | Retries | Detail |", "| `CLIENT_RETRY_DEDUP` | **PASS** | 85ms | 1 |", "1 retries (127ms)"},
		},
		{
			name: "failing_and_skipped",
			report: Report{
				ToolName: "github.issue.create",
				Mode:     ModeScript,
				Phases: []PhaseResult{
					{Phase: PhaseIdempotentUndoRepeat, Status: StatusFail, DurationMs: 250, Retries: 2, Detail: "undo mutated twice"},
					{Phase: PhaseGuardOrGateBoundary, Status: StatusSkip, DurationMs: 0, Retries: 0, Detail: "no guard"},
				},
			},
			wantSuiteAttrs: []string{`tests="2"`, `failures="1"`, `skipped="1"`, `duration_ms="250"`, `retries="2"`},
			wantCaseAttrs:  []string{`duration_ms="250"`, `retries="2"`, `<failure message="undo mutated twice"`, `<skipped message="no guard"`},
			wantMarkdown:   []string{"| `IDEMPOTENT_UNDO_REPEAT` | **FAIL** | 250ms | 2 | undo mutated twice |", "2 retries (250ms)"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.report
			r.finalize()
			raw, err := r.FormatJUnit()
			if err != nil {
				t.Fatalf("FormatJUnit: %v", err)
			}
			var parsed junitTestSuites
			if err := xml.Unmarshal(raw, &parsed); err != nil {
				t.Fatalf("invalid JUnit XML: %v\n%s", err, raw)
			}
			xmlStr := string(raw)
			for _, want := range append(tc.wantSuiteAttrs, tc.wantCaseAttrs...) {
				if !strings.Contains(xmlStr, want) {
					t.Fatalf("missing %q in JUnit XML:\n%s", want, xmlStr)
				}
			}
			md := r.FormatMarkdown()
			for _, want := range tc.wantMarkdown {
				if !strings.Contains(md, want) {
					t.Fatalf("missing %q in Markdown:\n%s", want, md)
				}
			}
			sum := r.FormatJUnitSummary("/tmp/out.xml")
			if !strings.Contains(sum, "/tmp/out.xml") || !strings.Contains(sum, "retries") {
				t.Fatalf("unexpected FormatJUnitSummary: %q", sum)
			}
		})
	}
}
