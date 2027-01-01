package main

import (
	"os"
	"path/filepath"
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
