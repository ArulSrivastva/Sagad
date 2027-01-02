package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScoreTraceOut(t *testing.T) {
	for name, tc := range map[string]struct {
		extra []string
		lines int
	}{
		"single run": {nil, 1},
		"multi run":  {[]string{"--runs", "3"}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "trace.jsonl")
			var out, errOut bytes.Buffer
			args := append([]string{"score", "--probe", "echo 1", "--task", "exit 0", "--trace-out", path}, tc.extra...)
			if code := run(args, &out, &errOut); code != 0 {
				t.Fatalf("code=%d stderr=%q", code, errOut.String())
			}
			raw, err := os.ReadFile(path) //nolint:gosec // temp file inside t.TempDir()
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(string(raw), `"resourceSpans"`); n != tc.lines {
				t.Fatalf("%d traces, want %d", n, tc.lines)
			}
		})
	}
}
