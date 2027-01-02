package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScoreCompare(t *testing.T) {
	dir := t.TempDir()
	secret := "synthetic-model-secret"
	t.Setenv("GITHUB_TOKEN", secret)
	first := filepath.Join(dir, secret+".json")
	multi := filepath.Join(dir, "multi.json")
	for path, data := range map[string]string{
		first: `{"passed":true,"score":90,"duration_ms":100,"task":"synthetic-model-secret"}`,
		multi: `{"total_runs":2,"passed_runs":1,"runs":[{"score":80,"duration_ms":90},{"score":60,"duration_ms":110,"failed_phases":["CONTROL_PROBE_DRIFT"]}]}`,
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, format := range []string{"markdown", "json"} {
		t.Run(format, func(t *testing.T) {
			var out bytes.Buffer
			if err := compareScores(&out, []string{first, multi}, format); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), secret) || !strings.Contains(out.String(), "[REDACTED]") {
				t.Fatalf("unexpected redaction: %q", out.String())
			}
			if format == "json" {
				var rows []scoreComparison
				if err := json.Unmarshal(out.Bytes(), &rows); err != nil {
					t.Fatal(err)
				}
				if len(rows) != 2 || rows[1].PassRate != 50 || rows[1].Cleanliness != 70 || rows[1].CanaryDrift != 1 || rows[1].Latency != 100 {
					t.Fatalf("wrong comparison: %+v", rows)
				}
			} else if !strings.Contains(out.String(), "| Pass rate | 100.00% | 50.00% |") {
				t.Fatalf("wrong matrix: %s", out.String())
			}
		})
	}
}
