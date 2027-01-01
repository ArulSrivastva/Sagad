package verify_test

import (
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

const trendSingleReportJSON = `{
  "tool_name": "checkout",
  "mode": "manifest",
  "phases": [
    {"phase": "HAPPY_PATH_ROUNDTRIP", "status": "PASS"},
    {"phase": "IDEMPOTENT_UNDO_REPEAT", "status": "FAIL"}
  ],
  "all_passed": false
}`

const trendSuiteReportJSON = `{
  "suite_name": "nightly",
  "entries": [
    {
      "name": "stripe-refund",
      "verdict": "FAIL",
      "report": {
        "tool_name": "stripe",
        "phases": [
          {"phase": "HAPPY_PATH_ROUNDTRIP", "status": "PASS"},
          {"phase": "CONCURRENT_DRIFT_CAS", "status": "UNVERIFIED"}
        ]
      }
    },
    {"name": "http-broken", "verdict": "ERROR", "error": "boom"}
  ],
  "all_passed": false
}`

func TestLoadTrendSnapshotAcceptsSingleReport(t *testing.T) {
	snap, err := verify.LoadTrendSnapshot([]byte(trendSingleReportJSON))
	if err != nil {
		t.Fatalf("LoadTrendSnapshot: %v", err)
	}
	got, ok := snap.Targets["checkout"]
	if !ok {
		t.Fatalf("target %q missing from snapshot: %#v", "checkout", snap.Targets)
	}
	if got["HAPPY_PATH_ROUNDTRIP"] != "PASS" || got["IDEMPOTENT_UNDO_REPEAT"] != "FAIL" {
		t.Fatalf("unexpected statuses for checkout: %#v", got)
	}
}

func TestLoadTrendSnapshotAcceptsSuiteReportAndEntryVerdicts(t *testing.T) {
	snap, err := verify.LoadTrendSnapshot([]byte(trendSuiteReportJSON))
	if err != nil {
		t.Fatalf("LoadTrendSnapshot: %v", err)
	}
	if len(snap.Targets) != 2 {
		t.Fatalf("want 2 targets, got %d: %#v", len(snap.Targets), snap.Targets)
	}
	if snap.Targets["stripe-refund"]["CONCURRENT_DRIFT_CAS"] != "UNVERIFIED" {
		t.Fatalf("nested suite phase lost: %#v", snap.Targets["stripe-refund"])
	}
	if snap.Targets["http-broken"]["ENTRY_VERDICT"] != "ERROR" {
		t.Fatalf("entry without a phase report must keep its verdict: %#v", snap.Targets["http-broken"])
	}
}

func TestLoadTrendSnapshotAcceptsReportList(t *testing.T) {
	list := "[" + trendSingleReportJSON + "," + trendSingleReportJSON + "]"
	snap, err := verify.LoadTrendSnapshot([]byte(list))
	if err != nil {
		t.Fatalf("LoadTrendSnapshot(list): %v", err)
	}
	// Two runs of the same target stay distinct and are labelled in list order,
	// so the same list always produces the same labels on both sides of a diff.
	if len(snap.Targets) != 2 {
		t.Fatalf("want 2 targets for 2 reports, got %#v", snap.Targets)
	}
	if _, ok := snap.Targets["checkout#2"]; !ok {
		t.Fatalf("second run of the same target must get a stable label, got %#v", snap.Targets)
	}
}

func TestLoadTrendSnapshotRejectsMalformed(t *testing.T) {
	cases := []struct {
		name string
		data string
		want string
	}{
		{name: "empty", data: "   ", want: "empty report"},
		{name: "not json", data: "suite: nightly", want: "expected a JSON object or array"},
		{name: "no phases", data: `{"tool_name":"checkout"}`, want: "no phases"},
		{name: "empty list", data: `[]`, want: "empty report list"},
		{name: "phase without status", data: `{"phases":[{"phase":"HAPPY_PATH_ROUNDTRIP"}]}`, want: "has no status"},
		{name: "phase without name", data: `{"phases":[{"status":"PASS"}]}`, want: "phase with no name"},
		{name: "trailing data", data: `{"phases":[{"phase":"A","status":"PASS"}]} {"phases":[]}`, want: "trailing data"},
		{name: "unknown phase status", data: `{"phases":[{"phase":"A","status":"PASSED"}]}`, want: "unknown status"},
		{name: "unknown suite verdict", data: `{"entries":[{"name":"t","verdict":"BROKEN"}]}`, want: "unknown verdict"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verify.LoadTrendSnapshot([]byte(tc.data))
			if err == nil {
				t.Fatalf("expected an error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestComputeTrendClassifiesEveryTransition(t *testing.T) {
	previous := `{"tool_name":"checkout","phases":[
		{"phase":"HAPPY_PATH_ROUNDTRIP","status":"FAIL"},
		{"phase":"IDEMPOTENT_UNDO_REPEAT","status":"PASS"},
		{"phase":"CONCURRENT_DRIFT_CAS","status":"PASS"},
		{"phase":"MID_FORWARD_TIMEOUT_UNKNOWN","status":"FAIL"},
		{"phase":"GUARD_OR_GATE_BOUNDARY","status":"PASS"}
	]}`
	current := `{"tool_name":"checkout","phases":[
		{"phase":"HAPPY_PATH_ROUNDTRIP","status":"PASS"},
		{"phase":"IDEMPOTENT_UNDO_REPEAT","status":"FAIL"},
		{"phase":"CONCURRENT_DRIFT_CAS","status":"PASS"},
		{"phase":"MID_FORWARD_TIMEOUT_UNKNOWN","status":"SKIP"},
		{"phase":"LATE_UNDO_REPLAY","status":"PASS"}
	]}`
	prevSnap, err := verify.LoadTrendSnapshot([]byte(previous))
	if err != nil {
		t.Fatalf("previous snapshot: %v", err)
	}
	curSnap, err := verify.LoadTrendSnapshot([]byte(current))
	if err != nil {
		t.Fatalf("current snapshot: %v", err)
	}

	rows := verify.ComputeTrend(prevSnap, curSnap)
	want := map[string]verify.TrendChange{
		"HAPPY_PATH_ROUNDTRIP":        verify.TrendNewlyFixed,
		"IDEMPOTENT_UNDO_REPEAT":      verify.TrendNewlyFailing,
		"CONCURRENT_DRIFT_CAS":        verify.TrendUnchanged,
		"MID_FORWARD_TIMEOUT_UNKNOWN": verify.TrendChanged,
		"LATE_UNDO_REPLAY":            verify.TrendNew,
		"GUARD_OR_GATE_BOUNDARY":      verify.TrendRemoved,
	}
	if len(rows) != len(want) {
		t.Fatalf("want %d rows, got %d: %#v", len(want), len(rows), rows)
	}
	for _, row := range rows {
		expected, ok := want[row.Phase]
		if !ok {
			t.Fatalf("unexpected phase in trend: %q", row.Phase)
		}
		if row.Change != expected {
			t.Fatalf("phase %q classified %q, want %q (before=%q after=%q)",
				row.Phase, row.Change, expected, row.Before, row.After)
		}
	}
	if rows[0].Change != verify.TrendNewlyFailing {
		t.Fatalf("regressions must sort first, got %q", rows[0].Change)
	}
	if rows[len(rows)-1].Change != verify.TrendUnchanged {
		t.Fatalf("unchanged rows must sort last, got %q", rows[len(rows)-1].Change)
	}
}

func TestComputeTrendWithoutPreviousRunMarksEverythingNew(t *testing.T) {
	curSnap, err := verify.LoadTrendSnapshot([]byte(trendSingleReportJSON))
	if err != nil {
		t.Fatalf("current snapshot: %v", err)
	}
	rows := verify.ComputeTrend(nil, curSnap)
	if len(rows) != 2 {
		t.Fatalf("want 2 rows, got %#v", rows)
	}
	for _, row := range rows {
		if row.Change != verify.TrendNew {
			t.Fatalf("row %#v: want %q without a previous run", row, verify.TrendNew)
		}
	}
}

func TestRenderTrendMarkdownSummarisesAndEscapes(t *testing.T) {
	previous := `{"suite_name":"nightly","entries":[
		{"name":"stripe|refund","verdict":"FAIL","report":{"phases":[{"phase":"HAPPY_PATH_ROUNDTRIP","status":"FAIL"}]}},
		{"name":"http-broken","verdict":"ERROR"}
	]}`
	current := `{"suite_name":"nightly","entries":[
		{"name":"stripe|refund","verdict":"PASS","report":{"phases":[{"phase":"HAPPY_PATH_ROUNDTRIP","status":"PASS"}]}},
		{"name":"http-broken","verdict":"ERROR"}
	]}`
	prevSnap, err := verify.LoadTrendSnapshot([]byte(previous))
	if err != nil {
		t.Fatalf("previous snapshot: %v", err)
	}
	curSnap, err := verify.LoadTrendSnapshot([]byte(current))
	if err != nil {
		t.Fatalf("current snapshot: %v", err)
	}

	out := verify.RenderTrendMarkdown("previous.json", verify.ComputeTrend(prevSnap, curSnap))
	for _, want := range []string{
		"### Sagad Verify Trend",
		"Compared with `previous.json`: 1 newly fixed, 0 newly failing, 0 changed, 0 new, 0 removed, 1 unchanged.",
		"| Target | Phase | Before | After | Change |",
		"| stripe\\|refund | HAPPY_PATH_ROUNDTRIP | FAIL | PASS | newly fixed |",
		"| http-broken | ENTRY_VERDICT | ERROR | ERROR | unchanged |",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered trend missing %q:\n%s", want, out)
		}
	}
}

func TestRenderTrendMarkdownScrubsSecrets(t *testing.T) {
	previous := `{"entries":[{"name":"leaky Bearer abcdef123456","verdict":"FAIL","report":{"phases":[{"phase":"HAPPY_PATH_ROUNDTRIP","status":"FAIL"}]}}]}`
	current := `{"entries":[{"name":"leaky Bearer abcdef123456","verdict":"PASS","report":{"phases":[{"phase":"HAPPY_PATH_ROUNDTRIP","status":"PASS"}]}}]}`
	prevSnap, err := verify.LoadTrendSnapshot([]byte(previous))
	if err != nil {
		t.Fatalf("previous snapshot: %v", err)
	}
	curSnap, err := verify.LoadTrendSnapshot([]byte(current))
	if err != nil {
		t.Fatalf("current snapshot: %v", err)
	}

	out := verify.RenderTrendMarkdown("previous.json", verify.ComputeTrend(prevSnap, curSnap))
	if strings.Contains(out, "abcdef123456") {
		t.Fatalf("secret leaked into trend table:\n%s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected redaction marker in trend table:\n%s", out)
	}
}

func TestRenderTrendMarkdownEmpty(t *testing.T) {
	if out := verify.RenderTrendMarkdown("previous.json", nil); out != "" {
		t.Fatalf("want empty section without rows, got %q", out)
	}
}

func TestRenderStickyPRCommentIncludesTrend(t *testing.T) {
	body := verify.RenderStickyPRComment(verify.PRCommentInput{
		ReportMarkdown: "### Sagad Verify: PASS",
		TrendMarkdown:  "### Sagad Verify Trend\n\n| Target | Phase | Before | After | Change |",
	})
	if !strings.HasPrefix(body, verify.PRCommentMarker) {
		t.Fatalf("sticky marker must stay first, got:\n%s", body)
	}
	reportAt := strings.Index(body, "### Sagad Verify: PASS")
	trendAt := strings.Index(body, "### Sagad Verify Trend")
	if reportAt < 0 || trendAt < 0 || trendAt < reportAt {
		t.Fatalf("trend section must follow the report section:\n%s", body)
	}
	if strings.Count(body, verify.PRCommentMarker) != 1 {
		t.Fatalf("expected exactly one sticky marker:\n%s", body)
	}
}

func TestComputeTrendTreatsSkipAsChangedNotFixedOrFailing(t *testing.T) {
	cases := []struct {
		name   string
		before string
		after  string
		want   verify.TrendChange
	}{
		{name: "pass to skip", before: "PASS", after: "SKIP", want: verify.TrendChanged},
		{name: "skip to pass", before: "SKIP", after: "PASS", want: verify.TrendChanged},
		{name: "fail to pass", before: "FAIL", after: "PASS", want: verify.TrendNewlyFixed},
		{name: "unverified to pass", before: "UNVERIFIED", after: "PASS", want: verify.TrendNewlyFixed},
		{name: "pass to unverified", before: "PASS", after: "UNVERIFIED", want: verify.TrendNewlyFailing},
		{name: "fail to unverified", before: "FAIL", after: "UNVERIFIED", want: verify.TrendChanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			previous := `{"tool_name":"checkout","phases":[{"phase":"HAPPY_PATH_ROUNDTRIP","status":"` + tc.before + `"}]}`
			current := `{"tool_name":"checkout","phases":[{"phase":"HAPPY_PATH_ROUNDTRIP","status":"` + tc.after + `"}]}`
			prevSnap, err := verify.LoadTrendSnapshot([]byte(previous))
			if err != nil {
				t.Fatalf("previous snapshot: %v", err)
			}
			curSnap, err := verify.LoadTrendSnapshot([]byte(current))
			if err != nil {
				t.Fatalf("current snapshot: %v", err)
			}
			rows := verify.ComputeTrend(prevSnap, curSnap)
			if len(rows) != 1 || rows[0].Change != tc.want {
				t.Fatalf("%s -> %s classified %#v, want %q", tc.before, tc.after, rows, tc.want)
			}
		})
	}
}

func TestLoadTrendSnapshotKeepsDuplicateEntryNamesApart(t *testing.T) {
	// Two entries share a name; the second passes while the first fails. If the
	// label collided, the later PASS would overwrite the FAIL and hide a
	// regression against a previous run.
	previous := `{"entries":[
		{"name":"refund","verdict":"PASS","report":{"phases":[{"phase":"HAPPY_PATH_ROUNDTRIP","status":"PASS"}]}},
		{"name":"refund","verdict":"PASS","report":{"phases":[{"phase":"HAPPY_PATH_ROUNDTRIP","status":"PASS"}]}}
	]}`
	current := `{"entries":[
		{"name":"refund","verdict":"FAIL","report":{"phases":[{"phase":"HAPPY_PATH_ROUNDTRIP","status":"FAIL"}]}},
		{"name":"refund","verdict":"PASS","report":{"phases":[{"phase":"HAPPY_PATH_ROUNDTRIP","status":"PASS"}]}}
	]}`
	prevSnap, err := verify.LoadTrendSnapshot([]byte(previous))
	if err != nil {
		t.Fatalf("previous snapshot: %v", err)
	}
	curSnap, err := verify.LoadTrendSnapshot([]byte(current))
	if err != nil {
		t.Fatalf("current snapshot: %v", err)
	}
	if len(curSnap.Targets) != 2 {
		t.Fatalf("want 2 distinct targets for duplicate names, got %#v", curSnap.Targets)
	}
	rows := verify.ComputeTrend(prevSnap, curSnap)
	failing := 0
	for _, row := range rows {
		if row.Change == verify.TrendNewlyFailing {
			failing++
		}
	}
	if failing != 1 {
		t.Fatalf("want exactly 1 newly failing row, got %d: %#v", failing, rows)
	}
}

func TestComputeTrendCarriesPhasesForwardWhenAnEntryOnlyReportsAVerdict(t *testing.T) {
	previous := `{"entries":[{"name":"stripe-refund","verdict":"PASS","report":{"phases":[
		{"phase":"HAPPY_PATH_ROUNDTRIP","status":"PASS"},
		{"phase":"IDEMPOTENT_UNDO_REPEAT","status":"PASS"}
	]}}]}`
	// This run the entry errored before any phase ran, so it only has a verdict.
	current := `{"entries":[{"name":"stripe-refund","verdict":"ERROR","error":"upstream 500"}]}`
	prevSnap, err := verify.LoadTrendSnapshot([]byte(previous))
	if err != nil {
		t.Fatalf("previous snapshot: %v", err)
	}
	curSnap, err := verify.LoadTrendSnapshot([]byte(current))
	if err != nil {
		t.Fatalf("current snapshot: %v", err)
	}
	rows := verify.ComputeTrend(prevSnap, curSnap)
	if len(rows) != 2 {
		t.Fatalf("want the 2 previous phases carried forward, got %#v", rows)
	}
	for _, row := range rows {
		if row.Change != verify.TrendNewlyFailing {
			t.Fatalf("row %#v: an entry that stopped reporting phases must read as a regression", row)
		}
	}
}

func TestLoadTrendSnapshotRejectsStrayTrailingDelimiter(t *testing.T) {
	_, err := verify.LoadTrendSnapshot([]byte(`{"phases":[{"phase":"A","status":"PASS"}]} ]`))
	if err == nil || !strings.Contains(err.Error(), "trailing data") {
		t.Fatalf("want a trailing-data error, got %v", err)
	}
}

func TestComputeTrendRecoversFromAnEntryError(t *testing.T) {
	// RunSuite records verdict ERROR with no report when an entry fails before
	// its phases, so the recovery direction must read as newly fixed.
	previous := `{"entries":[{"name":"stripe-refund","verdict":"ERROR","error":"upstream 500"}]}`
	current := `{"entries":[{"name":"stripe-refund","verdict":"PASS","report":{"phases":[
		{"phase":"HAPPY_PATH_ROUNDTRIP","status":"PASS"}
	]}}]}`
	prevSnap, err := verify.LoadTrendSnapshot([]byte(previous))
	if err != nil {
		t.Fatalf("previous snapshot: %v", err)
	}
	curSnap, err := verify.LoadTrendSnapshot([]byte(current))
	if err != nil {
		t.Fatalf("current snapshot: %v", err)
	}
	rows := verify.ComputeTrend(prevSnap, curSnap)
	if len(rows) != 1 {
		t.Fatalf("want 1 row, got %#v", rows)
	}
	if rows[0].Change != verify.TrendNewlyFixed {
		t.Fatalf("recovery from an entry ERROR must read as newly fixed, got %#v", rows[0])
	}
}

func TestLoadTrendSnapshotRejectsDuplicatePhases(t *testing.T) {
	_, err := verify.LoadTrendSnapshot([]byte(`{"phases":[
		{"phase":"HAPPY_PATH_ROUNDTRIP","status":"FAIL"},
		{"phase":"HAPPY_PATH_ROUNDTRIP","status":"PASS"}
	]}`))
	if err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("want a duplicate-phase error, got %v", err)
	}
}
