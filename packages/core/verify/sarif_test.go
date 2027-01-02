package verify

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFormatSARIF(t *testing.T) {
	t.Setenv("SAGAD_AGENT_TOKEN", "private-secret-value")
	for _, tc := range []struct {
		status PhaseStatus
		count  int
		level  string
	}{
		{StatusPass, 0, ""}, {StatusSkip, 0, ""}, {StatusFail, 1, "error"}, {StatusUnverified, 1, "warning"},
	} {
		t.Run(string(tc.status), func(t *testing.T) {
			report := &Report{ToolName: "private-secret-value", Phases: []PhaseResult{{Phase: PhaseHappyPathRoundtrip, Status: tc.status, Detail: "Bearer abcdefgh and private-secret-value"}}}
			raw, err := FormatSARIF([]*Report{report})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "abcdefgh") || strings.Contains(string(raw), "private-secret-value") {
				t.Fatalf("secret leaked: %s", raw)
			}
			var doc struct {
				Version string `json:"version"`
				Runs    []struct {
					Tool struct {
						Driver struct {
							Name string `json:"name"`
						} `json:"driver"`
					} `json:"tool"`
					Results []struct {
						RuleID  string `json:"ruleId"`
						Level   string `json:"level"`
						Message struct {
							Text string `json:"text"`
						} `json:"message"`
					} `json:"results"`
				} `json:"runs"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Version != "2.1.0" || len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "sagactl verify" {
				t.Fatalf("invalid envelope: %s", raw)
			}
			results := doc.Runs[0].Results
			if len(results) != tc.count {
				t.Fatalf("results=%v", results)
			}
			if tc.count > 0 && (results[0].Level != tc.level || results[0].RuleID != "HAPPY_PATH_ROUNDTRIP" || results[0].Message.Text == "") {
				t.Fatalf("invalid result: %v", results)
			}
		})
	}
}

func TestFormatSARIFExplicitShortSecrets(t *testing.T) {
	for _, secret := range []string{"x", "aB123"} {
		t.Run(secret, func(t *testing.T) {
			raw, err := FormatSARIF([]*Report{{ToolName: secret, Phases: []PhaseResult{{Phase: PhaseHappyPathRoundtrip, Status: StatusFail, Detail: secret}}}}, secret, "", secret+"long")
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Runs []struct {
					Results []struct {
						Message struct {
							Text string `json:"text"`
						} `json:"message"`
						Properties struct {
							ToolName string `json:"toolName"`
						} `json:"properties"`
					} `json:"results"`
				} `json:"runs"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			result := doc.Runs[0].Results[0]
			if strings.Contains(result.Message.Text, secret) || result.Properties.ToolName != "[REDACTED]" {
				t.Fatalf("explicit secret leaked: %s", raw)
			}
		})
	}
}
