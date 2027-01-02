package main

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeReportFixture(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAggregateReports(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		files    map[string]string
		wantErr  string
		reports  int
		passed   int
		failed   int
		skipped  int
		unver    int
		restored int
		leftOver int
	}{
		{
			name: "valid single verify report",
			files: map[string]string{"a.json": `{"tool_name":"demo","mode":"mock","passed":2,"failed":0,"skipped":1,"unverified":0,"phases":[{"phase":"S2","status":"pass","effect_class":"RESTORED"}]}`},
			reports: 1, passed: 2, skipped: 1, restored: 1,
		},
		{
			name: "mixed results across files and nested reports",
			files: map[string]string{
				"a.json": `{"tool_name":"alpha","phases":[{"phase":"S2","status":"pass","effect_class":"COMPENSATED"},{"phase":"S3","status":"fail","effect_class":"LEFT_OVER","detail":"password=synthetic-value left behind"}]}` ,
				"b.json": `{"reports":[{"tool_name":"beta","passed":1,"failed":0,"skipped":0,"unverified":1,"phases":[{"phase":"probe","status":"unverified","detail":"no probe"}]}]}` ,
			},
			reports: 2, passed: 2, failed: 1, unver: 1, leftOver: 1,
		},
		{
			name:    "malformed json",
			files:   map[string]string{"bad.json": `{"tool_name":`},
			wantErr: "malformed report",
		},
		{
			name:    "empty object is malformed",
			files:   map[string]string{"bad.json": `{}`},
			wantErr: "malformed report",
		},
		{
			name:    "unknown phase status is malformed",
			files:   map[string]string{"bad.json": `{"tool_name":"x","phases":[{"phase":"S1","status":"maybe"}]}`},
			wantErr: "unknown phase status",
		},
		{
			name:    "negative count is malformed",
			files:   map[string]string{"bad.json": `{"tool_name":"x","passed":-1}`},
			wantErr: "negative",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			var paths []string
			for name, content := range tt.files {
				paths = append(paths, writeReportFixture(t, dir, name, content))
			}
			summary, err := aggregateReports(paths, now)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if summary.Date != "2027-01-01" || summary.Reports != tt.reports ||
				summary.Passed != tt.passed || summary.Failed != tt.failed ||
				summary.Skipped != tt.skipped || summary.Unverified != tt.unver ||
				summary.Effects.Restored != tt.restored || summary.Effects.LeftOver != tt.leftOver {
				t.Fatalf("summary = %+v", summary)
			}
			for _, failure := range summary.Failures {
				if strings.Contains(failure.Detail, "synthetic-value") {
					t.Fatalf("failure detail was not redacted: %q", failure.Detail)
				}
			}
		})
	}
}

func TestReportCommandWritesDatedRedactedFiles(t *testing.T) {
	dir := t.TempDir()
	input := writeReportFixture(t, dir, "input.json",
		`{"tool_name":"demo","passed":0,"failed":1,"skipped":0,"unverified":0,"phases":[{"phase":"S2","status":"fail","effect_class":"LEFT_OVER","detail":"token=synthetic-value remained"}]}`)
	outDir := filepath.Join(dir, "out")
	cmd := newReportCmd()
	cmd.SetArgs([]string{"--out-dir", outDir, "--date", "2027-01-01", input})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sagad-report-2027-01-01.md", "sagad-report-2027-01-01.json"} {
		data, err := os.ReadFile(filepath.Join(outDir, name)) //nolint:gosec // test output path
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "synthetic-value") {
			t.Fatalf("%s contains an unredacted secret: %s", name, data)
		}
		if !strings.Contains(string(data), "2027-01-01") {
			t.Fatalf("%s is not dated: %s", name, data)
		}
	}
}

func TestReportCommandRejectsMalformedInput(t *testing.T) {
	dir := t.TempDir()
	input := writeReportFixture(t, dir, "bad.json", "not json")
	cmd := newReportCmd()
	cmd.SetArgs([]string{"--out-dir", filepath.Join(dir, "out"), input})
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "malformed report") {
		t.Fatalf("err = %v, want malformed report", err)
	}
}

func TestRenderReportCSV(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name           string
		files          []struct{ name, content string }
		wantRows       [][]string
		forbiddenTerms []string
		wantContains   []string
	}{
		{
			name: "valid single verify report",
			files: []struct{ name, content string }{
				{
					name:    "verify.json",
					content: `{"tool_name":"demo","mode":"mock","passed":1,"failed":0,"skipped":1,"unverified":0,"phases":[{"phase":"HAPPY_PATH_ROUNDTRIP","status":"pass","effect_class":"restored","detail":"ok"},{"phase":"IDEMPOTENT_UNDO_REPEAT","status":"skip","detail":"no undo"}]}`,
				},
			},
			wantRows: [][]string{
				{"date", "source", "target", "mode", "phase", "status", "effect_class", "detail"},
				{"2027-01-01", "verify.json", "demo", "mock", "HAPPY_PATH_ROUNDTRIP", "pass", "RESTORED", "ok"},
				{"2027-01-01", "verify.json", "demo", "mock", "IDEMPOTENT_UNDO_REPEAT", "skip", "", "no undo"},
			},
		},
		{
			name: "mixed results nested wrapper counts-only error-only and leftovers",
			files: []struct{ name, content string }{
				{
					name:    "mixed.json",
					content: `{"reports":[{"tool_name":"alpha","mode":"script","phases":[{"phase":"S2","status":"pass","effect_class":"COMPENSATED"},{"phase":"S3","status":"fail","effect_class":"LEFT_OVER","detail":"orphan record"}],"leftovers":["stripe_refund_orphan"]},{"tool_name":"beta","mode":"manifest","passed":3,"failed":0,"skipped":1,"unverified":0},{"tool_name":"gamma","mode":"mcp","error":"connection refused"},{"tool_name":"delta","mode":"mcp","failed":1,"error":"timeout"}]}`,
				},
			},
			wantRows: [][]string{
				{"date", "source", "target", "mode", "phase", "status", "effect_class", "detail"},
				{"2027-01-01", "mixed.json", "alpha", "script", "S2", "pass", "COMPENSATED", ""},
				{"2027-01-01", "mixed.json", "alpha", "script", "S3", "fail", "LEFT_OVER", "orphan record"},
				{"2027-01-01", "mixed.json", "alpha", "script", "", "fail", "LEFT_OVER", "stripe_refund_orphan"},
				{"2027-01-01", "mixed.json", "beta", "manifest", "", "summary", "", "passed=3 failed=0 skipped=1 unverified=0"},
				{"2027-01-01", "mixed.json", "gamma", "mcp", "", "fail", "", "connection refused"},
				{"2027-01-01", "mixed.json", "delta", "mcp", "", "fail", "", "timeout"},
			},
		},
		{
			name: "secret-scrubbed inputs across fields",
			files: []struct{ name, content string }{
				{ //nolint:gosec // synthetic test data verifying redaction
					name:    "report-sk_test_12345678.json",
					content: `{"tool_name":"api?api_key=synth-key-1","mode":"live","phases":[{"phase":"S1","status":"fail","effect_class":"LEFT_OVER","detail":"Bearer synth-bearer-token sk_test_9999abcd ghp_1234567890abcdef postgres://user:pass@host/db"},{"phase":"S2","status":"unverified","detail":"password=synth-pw-value"}]}`,
				},
			},
			forbiddenTerms: []string{
				"sk_test_12345678",
				"synth-key-1",
				"synth-bearer-token",
				"sk_test_9999abcd",
				"ghp_1234567890abcdef",
				"postgres://user:pass@host/db",
				"synth-pw-value",
			},
			wantContains: []string{"[REDACTED]"},
		},
		{
			name: "csv quoting and formula injection neutralization",
			files: []struct{ name, content string }{
				{
					name:    "inject.json",
					content: `{"tool_name":"=HYPERLINK(\"http://x\")","mode":" +cmd","phases":[{"phase":"\n=SUM(A1)","status":"fail","detail":"@SUM(A1), \"quoted\"\nline2"},{"phase":"-phase","status":"fail","detail":"  =2+2"}]}`,
				},
			},
			wantRows: [][]string{
				{"date", "source", "target", "mode", "phase", "status", "effect_class", "detail"},
				{"2027-01-01", "inject.json", "'=HYPERLINK(\"http://x\")", "' +cmd", "'\n=SUM(A1)", "fail", "", "'@SUM(A1), \"quoted\"\nline2"},
				{"2027-01-01", "inject.json", "'=HYPERLINK(\"http://x\")", "' +cmd", "'-phase", "fail", "", "'  =2+2"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			var paths []string
			for _, f := range tt.files {
				paths = append(paths, writeReportFixture(t, dir, f.name, f.content))
			}
			summary, err := aggregateReports(paths, now)
			if err != nil {
				t.Fatal(err)
			}
			data, err := renderReportCSV(summary)
			if err != nil {
				t.Fatal(err)
			}
			raw := string(data)
			for _, term := range tt.forbiddenTerms {
				if strings.Contains(raw, term) {
					t.Fatalf("csv leaked unredacted secret %q:\n%s", term, raw)
				}
			}
			for _, want := range tt.wantContains {
				if !strings.Contains(raw, want) {
					t.Fatalf("csv missing expected substring %q:\n%s", want, raw)
				}
			}
			rows, err := csv.NewReader(strings.NewReader(raw)).ReadAll()
			if err != nil {
				t.Fatalf("csv failed to parse: %v\n%s", err, raw)
			}
			if tt.wantRows != nil && !reflect.DeepEqual(rows, tt.wantRows) {
				t.Fatalf("rows mismatch:\ngot:  %#v\nwant: %#v", rows, tt.wantRows)
			}
			// JSON output must remain backward-compatible without internal Phases field.
			jsonData, err := json.Marshal(summary)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(jsonData), `"Phases"`) || strings.Contains(string(jsonData), `"phases"`) {
				t.Fatalf("json output unexpectedly includes Phases field: %s", jsonData)
			}
		})
	}
}

func TestReportCommandCSVFormat(t *testing.T) {
	dir := t.TempDir()
	input := writeReportFixture(t, dir, "input.json",
		`{"tool_name":"demo","mode":"mock","phases":[{"phase":"S2","status":"fail","effect_class":"LEFT_OVER","detail":"Bearer synth-secret-token remained"}]}`)
	outDir := filepath.Join(dir, "out")
	cmd := newReportCmd()
	cmd.SetArgs([]string{"--out-dir", outDir, "--format", "csv", "--date", "2027-01-01", input})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "sagad-report-2027-01-01.csv" {
		t.Fatalf("unexpected output files: %v", entries)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "sagad-report-2027-01-01.csv")) //nolint:gosec // test output path
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "synth-secret-token") {
		t.Fatalf("csv contains unredacted secret: %s", data)
	}
	if !strings.Contains(string(data), "2027-01-01") || !strings.Contains(string(data), "[REDACTED]") {
		t.Fatalf("csv missing date or redaction marker: %s", data)
	}

	badCmd := newReportCmd()
	badCmd.SetArgs([]string{"--out-dir", outDir, "--format", "xml", input})
	badCmd.SilenceErrors = true
	badCmd.SilenceUsage = true
	if err := badCmd.Execute(); err == nil || !strings.Contains(err.Error(), "want md, json, csv, or both") {
		t.Fatalf("err = %v, want invalid format error", err)
	}
}
