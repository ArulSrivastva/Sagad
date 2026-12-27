package watch

import (
	"encoding/json"
	"fmt"
	"strings"
)

// FormatText renders a clear readiness and coverage report for terminal display.
func (s *Summary) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Sagad Watch-Only Readiness Report (window=%s)\n", s.Since)
	fmt.Fprintf(&b, "Observed calls: %d total (%d reads, %d writes)\n", s.TotalCalls, s.ReadCalls, s.WriteCalls)
	fmt.Fprintf(&b, "Write endpoint coverage: %d of %d write endpoints covered by verified undo (%.1f%%)\n",
		s.WriteEndpointCovered, s.WriteEndpointTotal, s.CoveragePercent)
	fmt.Fprintf(&b, "Write breakdown: verified=%d, unverified=%d, no_undo=%d\n",
		s.VerifiedWriteCalls, s.UnverifiedWriteCalls, s.NoUndoWriteCalls)
	if len(s.UncoveredEndpoints) > 0 {
		b.WriteString("\nUncovered / Unverified Write Endpoints:\n")
		for _, ep := range s.UncoveredEndpoints {
			label := ep.Method + " " + ep.TargetPath
			if ep.ToolName != "" {
				label = ep.ToolName + " (" + ep.Method + " " + ep.TargetPath + ")"
			}
			fmt.Fprintf(&b, "  - %-40s coverage=%-15s calls=%d\n", label, ep.UndoCoverage, ep.Calls)
		}
		b.WriteString("\nNext steps:\n")
		b.WriteString("  1. Run `sagactl verify --probe ... --act ... --undo ...` or `sagactl draft` to generate/test undo contracts.\n")
		b.WriteString("  2. Re-run `sagactl verify --manifest <path> --stamp` so write calls move to VERIFIED_UNDO.\n")
	}
	return b.String()
}

// FormatMarkdown renders the watch coverage report as Markdown for CI summaries or PR comments.
func (s *Summary) FormatMarkdown() string {
	var b strings.Builder
	b.WriteString("### Sagad Watch-Only Readiness Report\n\n")
	fmt.Fprintf(&b, "- **Window:** `%s`\n", s.Since)
	fmt.Fprintf(&b, "- **Observed Calls:** %d (%d reads, %d writes)\n", s.TotalCalls, s.ReadCalls, s.WriteCalls)
	fmt.Fprintf(&b, "- **Verified Undo Coverage:** **%d of %d** write endpoints (**%.1f%%**)\n\n",
		s.WriteEndpointCovered, s.WriteEndpointTotal, s.CoveragePercent)
	if len(s.Endpoints) > 0 {
		b.WriteString("| Method | Tool | Path | Undo Coverage | Calls |\n")
		b.WriteString("|---|---|---|---|---|\n")
		for _, ep := range s.Endpoints {
			tool := ep.ToolName
			if tool == "" {
				tool = "-"
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | **%s** | %d |\n",
				ep.Method, tool, ep.TargetPath, ep.UndoCoverage, ep.Calls)
		}
	}
	return b.String()
}

// FormatJSON renders pretty-printed JSON telemetry summary.
func (s *Summary) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(s, "", "  ")
}
