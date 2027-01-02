package verify

import (
	"encoding/json"
	"fmt"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// FormatSARIF renders failed and unverified phases as SARIF 2.1.0 results.
// Reports from suites or repeated trials share one run. No source locations
// are invented for runtime findings.
func FormatSARIF(reports []*Report, secrets ...string) ([]byte, error) {
	results := make([]map[string]any, 0)
	rules := make([]map[string]any, 0)
	seen := make(map[string]bool)
	for index, report := range reports {
		if report == nil {
			continue
		}
		for _, phase := range report.Phases {
			if phase.Status != StatusFail && phase.Status != StatusUnverified {
				continue
			}
			id := redact.Scrub(string(phase.Phase), secrets...)
			if id == "" {
				id = "SAGAD_VERIFICATION"
			}
			if !seen[id] {
				rules = append(rules, map[string]any{"id": id, "shortDescription": map[string]string{"text": "Sagad verification phase " + id}})
				seen[id] = true
			}
			level := "error"
			if phase.Status == StatusUnverified {
				level = "warning"
			}
			message := redact.Scrub(fmt.Sprintf("%s: %s (%s). %s", report.ToolName, id, phase.Status, phase.Detail), secrets...)
			results = append(results, map[string]any{
				"ruleId": id, "level": level, "message": map[string]string{"text": message},
				"properties": map[string]any{"reportIndex": index, "toolName": redact.Scrub(report.ToolName, secrets...), "phaseStatus": string(phase.Status), "durationMs": phase.DurationMs},
			})
		}
	}
	return json.MarshalIndent(map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "sagactl verify", "rules": rules}}, "results": results}},
	}, "", "  ")
}
