// Package verify implements the deterministic 6-phase fault-injection contract
// verifier (`sagactl verify`) for OCS manifests and standalone MCP tool pairs.
package verify

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// Mode selects how the verifier drives the tool under test.
type Mode string

const (
	ModeManifest Mode = "manifest"
	ModeMCP      Mode = "mcp"
	ModeScript   Mode = "script"
	ModeChain    Mode = "chain"
)

// PhaseName identifies one phase in the deterministic fault matrix.
type PhaseName string

const (
	PhaseHappyPathRoundtrip    PhaseName = "HAPPY_PATH_ROUNDTRIP"
	PhaseIdempotentUndoRepeat  PhaseName = "IDEMPOTENT_UNDO_REPEAT"
	PhaseClientRetryDedup      PhaseName = "CLIENT_RETRY_DEDUP"
	PhaseMidForwardTimeout         PhaseName = "MID_FORWARD_TIMEOUT_UNKNOWN"
	PhaseConcurrentDriftCAS        PhaseName = "CONCURRENT_DRIFT_CAS"
	PhaseMidCompensateRecovery     PhaseName = "MID_COMPENSATE_CRASH_RECOVERY"
	PhaseGuardOrGateBoundary       PhaseName = "GUARD_OR_GATE_BOUNDARY"
	PhaseLateUndoReplay            PhaseName = "LATE_UNDO_REPLAY"
	PhaseOddInputsAndChains        PhaseName = "ODD_INPUTS_AND_CHAINS"
	PhaseConcurrentAgentSurvival   PhaseName = "CONCURRENT_AGENT_SURVIVAL"
	PhaseMidflightPermissionRevoke PhaseName = "MIDFLIGHT_PERMISSION_REVOKE"
)

// PhaseStatus reports the outcome of a single verification phase.
type PhaseStatus string

const (
	StatusPass       PhaseStatus = "PASS"
	StatusFail       PhaseStatus = "FAIL"
	StatusSkip       PhaseStatus = "SKIP"
	StatusUnverified PhaseStatus = "UNVERIFIED"
)

// EffectClass classifies the post-undo accounting outcome for a phase or effect.
type EffectClass string

const (
	EffectRestored     EffectClass = "RESTORED"
	EffectCompensated  EffectClass = "COMPENSATED"
	EffectLeftOver     EffectClass = "LEFT_OVER"
	EffectIrreversible EffectClass = "IRREVERSIBLE"
)

// PhaseResult captures timing, status, and diagnostic evidence for one phase.
type PhaseResult struct {
	Phase       PhaseName   `json:"phase"`
	Status      PhaseStatus `json:"status"`
	EffectClass EffectClass `json:"effect_class,omitempty"`
	DurationMs  int64       `json:"duration_ms"`
	Retries     int         `json:"retries,omitempty"`
	Detail      string      `json:"detail,omitempty"`
	Before      string      `json:"before,omitempty"`
	After       string      `json:"after,omitempty"`
}

// Report is the complete output emitted by sagactl verify.
type Report struct {
	ToolName     string            `json:"tool_name"`
	Mode         Mode              `json:"mode"`
	Phases       []PhaseResult     `json:"phases"`
	Passed       int               `json:"passed"`
	Failed       int               `json:"failed"`
	Skipped      int               `json:"skipped"`
	Unverified   int               `json:"unverified,omitempty"`
	AllPassed    bool              `json:"all_passed"`
	DurationMs   int64             `json:"duration_ms"`
	TotalRetries int               `json:"total_retries,omitempty"`
	Leftovers    *leftovers.Report `json:"leftovers,omitempty"`
}

func (r *Report) finalize() {
	r.ToolName = redact.Scrub(r.ToolName)
	r.Passed = 0
	r.Failed = 0
	r.Skipped = 0
	r.Unverified = 0
	r.TotalRetries = 0
	var total int64
	for i := range r.Phases {
		p := &r.Phases[i]
		p.Detail = redact.Scrub(p.Detail)
		p.Before = redact.Scrub(p.Before)
		p.After = redact.Scrub(p.After)
		total += p.DurationMs
		r.TotalRetries += p.Retries
		switch p.Status {
		case StatusPass:
			r.Passed++
		case StatusFail:
			r.Failed++
		case StatusSkip:
			r.Skipped++
		case StatusUnverified:
			r.Unverified++
		}
	}
	if r.Leftovers != nil {
		scrubLeftoversReport(r.Leftovers)
	}
	r.DurationMs = total
	r.AllPassed = r.Failed == 0 && r.Unverified == 0
}

func scrubLeftoversReport(lo *leftovers.Report) {
	if lo == nil {
		return
	}
	lo.Target = redact.Scrub(lo.Target)
	lo.ReasonCode = redact.Scrub(lo.ReasonCode)
	for i, s := range lo.Undone {
		lo.Undone[i] = redact.Scrub(s)
	}
	for i := range lo.ResidualDiffs {
		lo.ResidualDiffs[i].Path = redact.Scrub(lo.ResidualDiffs[i].Path)
		lo.ResidualDiffs[i].Want = redact.Scrub(lo.ResidualDiffs[i].Want)
		lo.ResidualDiffs[i].Got = redact.Scrub(lo.ResidualDiffs[i].Got)
	}
	for i := range lo.SideEffects {
		lo.SideEffects[i].Kind = redact.Scrub(lo.SideEffects[i].Kind)
		lo.SideEffects[i].Description = redact.Scrub(lo.SideEffects[i].Description)
		lo.SideEffects[i].SuggestedRemediation = redact.Scrub(lo.SideEffects[i].SuggestedRemediation)
		lo.SideEffects[i].DraftMessage = redact.Scrub(lo.SideEffects[i].DraftMessage)
	}
	for i, rec := range lo.Recommendations {
		lo.Recommendations[i] = redact.Scrub(rec)
	}
}

// FormatTable renders a human-readable terminal scorecard.
func (r *Report) FormatTable() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Sagad Fault Verification Report: %s (mode=%s)\n", redact.Scrub(r.ToolName), r.Mode)
	fmt.Fprintf(&b, "%-32s %-6s %8s  %s\n", "PHASE", "STATUS", "TIME", "DETAIL")
	for _, p := range r.Phases {
		status := string(p.Status)
		if p.EffectClass != "" {
			status = fmt.Sprintf("%s[%s]", p.Status, p.EffectClass)
		}
		fmt.Fprintf(&b, "%-32s %-18s %6dms  %s\n", p.Phase, status, p.DurationMs, redact.Scrub(p.Detail))
	}
	fmt.Fprintf(&b, "Summary: %d passed, %d failed, %d unverified, %d skipped (%dms)\n", r.Passed, r.Failed, r.Unverified, r.Skipped, r.DurationMs)
	if r.Leftovers != nil && !r.Leftovers.IsEmpty() {
		b.WriteString("\n")
		b.WriteString(r.Leftovers.FormatText())
	}
	return b.String()
}

// FormatJSON renders a pretty-printed machine-readable JSON report.
func (r *Report) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// FormatMarkdown renders a GitHub PR comment / step summary table.
func (r *Report) FormatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "### Sagad Verify: `%s` (`%s`)\n\n", redact.Scrub(r.ToolName), r.Mode)
	b.WriteString("| Phase | Status | Time | Retries | Detail |\n")
	b.WriteString("|---|---|---|---|---|\n")
	totalRetries := 0
	for _, p := range r.Phases {
		totalRetries += p.Retries
		detail := strings.ReplaceAll(redact.Scrub(p.Detail), "|", "\\|")
		fmt.Fprintf(&b, "| `%s` | **%s** | %dms | %d | %s |\n", p.Phase, p.Status, p.DurationMs, p.Retries, detail)
	}
	fmt.Fprintf(&b, "\n**Summary:** %d passed, %d failed, %d skipped, %d retries (%dms)\n", r.Passed, r.Failed, r.Skipped, totalRetries, r.DurationMs)
	if r.Leftovers != nil && !r.Leftovers.IsEmpty() {
		b.WriteString("\n")
		b.WriteString(r.Leftovers.FormatMarkdown())
	}
	return b.String()
}

type junitTestSuites struct {
	XMLName xml.Name         `xml:"testsuites"`
	Suites  []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name       string          `xml:"name,attr"`
	Tests      int             `xml:"tests,attr"`
	Failures   int             `xml:"failures,attr"`
	Skipped    int             `xml:"skipped,attr"`
	Time       string          `xml:"time,attr"`
	DurationMs int64           `xml:"duration_ms,attr"`
	Retries    int             `xml:"retries,attr"`
	Cases      []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	Name       string        `xml:"name,attr"`
	ClassName  string        `xml:"classname,attr"`
	Time       string        `xml:"time,attr"`
	DurationMs int64         `xml:"duration_ms,attr"`
	Retries    int           `xml:"retries,attr"`
	Failure    *junitFailure `xml:"failure,omitempty"`
	Skipped    *junitSkipped `xml:"skipped,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

type junitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
}

// FormatJUnit renders a JUnit XML report consumable by GitHub Actions, GitLab, and Buildkite.
func (r *Report) FormatJUnit() ([]byte, error) {
	totalRetries := 0
	cases := make([]junitTestCase, 0, len(r.Phases))
	for _, p := range r.Phases {
		totalRetries += p.Retries
		tc := junitTestCase{
			Name:       string(p.Phase),
			ClassName:  redact.Scrub(r.ToolName),
			Time:       fmt.Sprintf("%.3f", float64(p.DurationMs)/1000.0),
			DurationMs: p.DurationMs,
			Retries:    p.Retries,
		}
		detail := redact.Scrub(p.Detail)
		switch p.Status {
		case StatusFail, StatusUnverified:
			tc.Failure = &junitFailure{Message: detail, Body: detail}
		case StatusSkip:
			tc.Skipped = &junitSkipped{Message: detail}
		}
		cases = append(cases, tc)
	}
	suite := junitTestSuite{
		Name:       fmt.Sprintf("sagad.verify.%s", redact.Scrub(r.ToolName)),
		Tests:      len(r.Phases),
		Failures:   r.Failed,
		Skipped:    r.Skipped,
		Time:       fmt.Sprintf("%.3f", float64(r.DurationMs)/1000.0),
		DurationMs: r.DurationMs,
		Retries:    totalRetries,
		Cases:      cases,
	}
	out, err := xml.MarshalIndent(junitTestSuites{Suites: []junitTestSuite{suite}}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), out...), nil
}

// FormatJUnitSummary returns a concise single-line summary for --junit-out output.
func (r *Report) FormatJUnitSummary(outPath string) string {
	totalRetries := 0
	for _, p := range r.Phases {
		totalRetries += p.Retries
	}
	return fmt.Sprintf("JUnit XML written to %s (%d tests, %d failures, %d skipped, %d retries, %dms)\n",
		outPath, len(r.Phases), r.Failed, r.Skipped, totalRetries, r.DurationMs)
}
