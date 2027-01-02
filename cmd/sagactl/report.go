package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
	"github.com/spf13/cobra"
)

// reportSummary is the dated, redacted aggregate export written by `sagactl report`.
// It intentionally contains counts and scrubbed failure details only: raw
// phase before/after snapshots and other input fields are never copied out.
type reportSummary struct {
	GeneratedAt string          `json:"generated_at"`
	Date        string          `json:"date"`
	Reports     int             `json:"reports"`
	Targets     []string        `json:"targets"`
	Passed      int             `json:"passed"`
	Failed      int             `json:"failed"`
	Skipped     int             `json:"skipped"`
	Unverified  int             `json:"unverified"`
	Effects     reportEffects   `json:"effects"`
	Failures    []reportFailure `json:"failures"`
	Sources     []reportSource  `json:"sources"`
	Phases      []reportPhase   `json:"-"`
}

type reportPhase struct {
	Source      string
	Target      string
	Mode        string
	Phase       string
	Status      string
	EffectClass string
	Detail      string
}

type reportEffects struct {
	Restored     int `json:"RESTORED"`
	Compensated  int `json:"COMPENSATED"`
	LeftOver     int `json:"LEFT_OVER"`
	Irreversible int `json:"IRREVERSIBLE"`
}

type reportFailure struct {
	Source      string `json:"source"`
	Target      string `json:"target,omitempty"`
	Phase       string `json:"phase,omitempty"`
	Status      string `json:"status"`
	EffectClass string `json:"effect_class,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

type reportSource struct {
	Source     string `json:"source"`
	Target     string `json:"target,omitempty"`
	Mode       string `json:"mode,omitempty"`
	Passed     int    `json:"passed"`
	Failed     int    `json:"failed"`
	Skipped    int    `json:"skipped"`
	Unverified int    `json:"unverified"`
}

// inputReport accepts the JSON shapes sagactl already emits: a single
// verify report (tool_name/phases/passed/...), and score/multi-run style
// wrappers that nest reports under reports/runs/results. Pointer counts
// distinguish "absent" (derive from phases) from an explicit zero.
type inputReport struct {
	ToolName   string            `json:"tool_name"`
	Target     string            `json:"target"`
	Name       string            `json:"name"`
	Mode       string            `json:"mode"`
	Passed     *int              `json:"passed"`
	Failed     *int              `json:"failed"`
	Skipped    *int              `json:"skipped"`
	Unverified *int              `json:"unverified"`
	Phases     []inputPhase      `json:"phases"`
	Reports    []json.RawMessage `json:"reports"`
	Runs       []json.RawMessage `json:"runs"`
	Results    []json.RawMessage `json:"results"`
	Leftovers  []string          `json:"leftovers"`
	Error      string            `json:"error"`
}

type inputPhase struct {
	Phase       string `json:"phase"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	EffectClass string `json:"effect_class"`
	Detail      string `json:"detail"`
	Error       string `json:"error"`
}

func newReportCmd() *cobra.Command {
	var outDir, format, date, webhook string
	var allowPrivate bool
	cmd := &cobra.Command{
		Use:   "report <report.json> [report.json...]",
		Short: "Aggregate verify/score JSON reports into a dated redacted report",
		Long: "Aggregate one or more existing sagactl verify/score JSON reports " +
			"into a dated, redacted Markdown, JSON, or CSV summary (--format both " +
			"writes md and json). Details are scrubbed with the shared redaction rules; " +
			"raw snapshots are not copied.",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			now := time.Now().UTC()
			if date != "" {
				parsed, err := time.Parse("2006-01-02", date)
				if err != nil {
					return fmt.Errorf("invalid --date %q: want YYYY-MM-DD", date)
				}
				now = parsed
			}
			// Reject a bad URL before writing anything.
			var hook *notifier
			if webhook != "" {
				var err error
				if hook, err = newNotifier(webhook, allowPrivate); err != nil {
					return err
				}
			}
			summary, err := aggregateReports(args, now)
			if err != nil {
				return err
			}
			paths, err := writeReportSummary(summary, outDir, format)
			if err != nil {
				return err
			}
			for _, p := range paths {
				if _, err := fmt.Fprintln(cmd.OutOrStdout(), p); err != nil { return err }
			}
			if hook != nil && (summary.Failed > 0 || summary.Unverified > 0 || len(summary.Failures) > 0) {
				return hook.send(cmd.Context(), summary)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&outDir, "out-dir", ".", "directory for the dated report files")
	cmd.Flags().StringVar(&format, "format", "both", "output format: md, json, csv, or both")
	cmd.Flags().StringVar(&date, "date", "", "report date YYYY-MM-DD (default: today, UTC)")
	cmd.Flags().StringVar(&webhook, "notify-webhook", "",
		"POST a redacted failure summary to this URL (signed if "+notifySecretEnv+" is set)")
	cmd.Flags().BoolVar(&allowPrivate, "allow-private-network", false,
		"Allow a loopback/private --notify-webhook (local dev/tests only)")
	return cmd
}

func aggregateReports(paths []string, now time.Time) (*reportSummary, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("no report files given")
	}
	summary := &reportSummary{
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Date:        now.UTC().Format("2006-01-02"),
		Targets:     []string{},
		Failures:    []reportFailure{},
		Sources:     []reportSource{},
		Phases:      []reportPhase{},
	}
	targets := map[string]bool{}
	for _, path := range paths {
		data, err := os.ReadFile(path) //nolint:gosec // path is a user-supplied CLI argument
		if err != nil {
			return nil, fmt.Errorf("read report %s: %w", filepath.Base(path), err)
		}
		source := redact.Scrub(filepath.Base(path))
		if err := aggregateReportData(summary, targets, source, data); err != nil {
			return nil, fmt.Errorf("%s: %w", source, err)
		}
	}
	for target := range targets {
		summary.Targets = append(summary.Targets, target)
	}
	sort.Strings(summary.Targets)
	return summary, nil
}

func aggregateReportData(summary *reportSummary, targets map[string]bool, source string, data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("malformed report: empty file")
	}
	// A top-level array is a list of reports; anything else must be an object.
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return fmt.Errorf("malformed report: %w", err)
		}
		if len(items) == 0 {
			return fmt.Errorf("malformed report: empty report list")
		}
		for _, item := range items {
			if err := aggregateReportData(summary, targets, source, item); err != nil {
				return err
			}
		}
		return nil
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("malformed report: expected a JSON object or array")
	}
	var in inputReport
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("malformed report: %w", err)
	}
	if dec.More() {
		return fmt.Errorf("malformed report: trailing data after JSON object")
	}
	nested := append(append(append([]json.RawMessage{}, in.Reports...), in.Runs...), in.Results...)
	if len(nested) > 0 {
		for _, item := range nested {
			if err := aggregateReportData(summary, targets, source, item); err != nil {
				return err
			}
		}
		return nil
	}
	return aggregateOneReport(summary, targets, source, &in)
}

func aggregateOneReport(summary *reportSummary, targets map[string]bool, source string, in *inputReport) error {
	target := firstNonEmpty(in.ToolName, in.Target, in.Name)
	hasCounts := in.Passed != nil || in.Failed != nil || in.Skipped != nil || in.Unverified != nil
	if target == "" && !hasCounts && len(in.Phases) == 0 && in.Error == "" {
		return fmt.Errorf("malformed report: no target, counts, phases, or error")
	}
	for name, count := range map[string]*int{
		"passed": in.Passed, "failed": in.Failed, "skipped": in.Skipped, "unverified": in.Unverified,
	} {
		if count != nil && *count < 0 {
			return fmt.Errorf("malformed report: %s count is negative", name)
		}
	}

	// Derive counts from phases when the producer omitted them, and always
	// walk phases for effect classes and redacted failure details.
	derived := reportSource{}
	for _, phase := range in.Phases {
		status, err := normalizePhaseStatus(phase.Status)
		if err != nil {
			return err
		}
		switch status {
		case "pass":
			derived.Passed++
		case "fail":
			derived.Failed++
		case "skip":
			derived.Skipped++
		case "unverified":
			derived.Unverified++
		}
		if err := countEffect(&summary.Effects, phase.EffectClass); err != nil {
			return err
		}
		phaseName := redact.Scrub(firstNonEmpty(phase.Phase, phase.Name))
		effectClass := strings.ToUpper(strings.TrimSpace(phase.EffectClass))
		detail := redact.Scrub(firstNonEmpty(phase.Detail, phase.Error))
		summary.Phases = append(summary.Phases, reportPhase{
			Source:      source,
			Target:      redact.Scrub(target),
			Mode:        redact.Scrub(in.Mode),
			Phase:       phaseName,
			Status:      status,
			EffectClass: effectClass,
			Detail:      detail,
		})
		if status == "fail" || status == "unverified" {
			summary.Failures = append(summary.Failures, reportFailure{
				Source:      source,
				Target:      redact.Scrub(target),
				Phase:       phaseName,
				Status:      status,
				EffectClass: effectClass,
				Detail:      detail,
			})
		}
	}

	entry := reportSource{
		Source:     source,
		Target:     redact.Scrub(target),
		Mode:       redact.Scrub(in.Mode),
		Passed:     countOr(in.Passed, derived.Passed),
		Failed:     countOr(in.Failed, derived.Failed),
		Skipped:    countOr(in.Skipped, derived.Skipped),
		Unverified: countOr(in.Unverified, derived.Unverified),
	}
	if in.Error != "" && len(in.Phases) == 0 {
		detail := redact.Scrub(in.Error)
		if entry.Failed == 0 {
			entry.Failed = 1
			summary.Failures = append(summary.Failures, reportFailure{
				Source: source, Target: entry.Target, Status: "fail", Detail: detail,
			})
		}
		summary.Phases = append(summary.Phases, reportPhase{
			Source: source, Target: entry.Target, Mode: entry.Mode,
			Status: "fail", Detail: detail,
		})
	} else if len(in.Phases) == 0 {
		summary.Phases = append(summary.Phases, reportPhase{
			Source: source, Target: entry.Target, Mode: entry.Mode,
			Status: "summary",
			Detail: fmt.Sprintf("passed=%d failed=%d skipped=%d unverified=%d",
				entry.Passed, entry.Failed, entry.Skipped, entry.Unverified),
		})
	}
	for _, leftover := range in.Leftovers {
		summary.Effects.LeftOver++
		detail := redact.Scrub(leftover)
		summary.Failures = append(summary.Failures, reportFailure{
			Source: source, Target: entry.Target, Status: "fail",
			EffectClass: "LEFT_OVER", Detail: detail,
		})
		summary.Phases = append(summary.Phases, reportPhase{
			Source: source, Target: entry.Target, Mode: entry.Mode,
			Status: "fail", EffectClass: "LEFT_OVER", Detail: detail,
		})
	}

	summary.Reports++
	summary.Passed += entry.Passed
	summary.Failed += entry.Failed
	summary.Skipped += entry.Skipped
	summary.Unverified += entry.Unverified
	summary.Sources = append(summary.Sources, entry)
	if entry.Target != "" {
		targets[entry.Target] = true
	}
	return nil
}

func normalizePhaseStatus(status string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pass", "passed":
		return "pass", nil
	case "fail", "failed", "error":
		return "fail", nil
	case "skip", "skipped":
		return "skip", nil
	case "unverified":
		return "unverified", nil
	default:
		return "", fmt.Errorf("malformed report: unknown phase status %q", status)
	}
}

func countEffect(effects *reportEffects, effect string) error {
	switch strings.ToUpper(strings.TrimSpace(effect)) {
	case "":
	case "RESTORED":
		effects.Restored++
	case "COMPENSATED":
		effects.Compensated++
	case "LEFT_OVER":
		effects.LeftOver++
	case "IRREVERSIBLE":
		effects.Irreversible++
	default:
		return fmt.Errorf("malformed report: unknown effect_class %q", effect)
	}
	return nil
}

func countOr(count *int, fallback int) int {
	if count != nil {
		return *count
	}
	return fallback
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func writeReportSummary(summary *reportSummary, outDir, format string) ([]string, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "md" && format != "json" && format != "csv" && format != "both" {
		return nil, fmt.Errorf("invalid --format %q: want md, json, csv, or both", format)
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, fmt.Errorf("create report directory: %w", err)
	}
	var paths []string
	if format == "md" || format == "both" {
		path := filepath.Join(outDir, "sagad-report-"+summary.Date+".md")
		if err := os.WriteFile(path, []byte(renderReportMarkdown(summary)), 0o600); err != nil {
			return nil, fmt.Errorf("write report: %w", err)
		}
		paths = append(paths, path)
	}
	if format == "json" || format == "both" {
		data, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("encode report: %w", err)
		}
		path := filepath.Join(outDir, "sagad-report-"+summary.Date+".json")
		if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
			return nil, fmt.Errorf("write report: %w", err)
		}
		paths = append(paths, path)
	}
	if format == "csv" {
		data, err := renderReportCSV(summary)
		if err != nil {
			return nil, fmt.Errorf("encode report: %w", err)
		}
		path := filepath.Join(outDir, "sagad-report-"+summary.Date+".csv")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return nil, fmt.Errorf("write report: %w", err)
		}
		paths = append(paths, path)
	}
	return paths, nil
}

func renderReportCSV(summary *reportSummary) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	header := []string{"date", "source", "target", "mode", "phase", "status", "effect_class", "detail"}
	if err := w.Write(header); err != nil {
		return nil, err
	}
	for _, p := range summary.Phases {
		row := []string{
			csvCell(summary.Date),
			csvCell(p.Source),
			csvCell(p.Target),
			csvCell(p.Mode),
			csvCell(p.Phase),
			csvCell(p.Status),
			csvCell(p.EffectClass),
			csvCell(p.Detail),
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func csvCell(s string) string {
	s = redact.Scrub(s)
	if s == "" {
		return ""
	}
	switch s[0] {
	case '\t', '\r', '\n':
		return "'" + s
	}
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + s
		}
	}
	return s
}

func renderReportMarkdown(summary *reportSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Sagad verification report — %s\n\n", summary.Date)
	fmt.Fprintf(&b, "Generated: %s\n\n", summary.GeneratedAt)
	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- Reports: %d\n", summary.Reports)
	fmt.Fprintf(&b, "- Targets: %s\n", strings.Join(summary.Targets, ", "))
	fmt.Fprintf(&b, "- Passed: %d\n- Failed: %d\n- Skipped: %d\n- Unverified: %d\n",
		summary.Passed, summary.Failed, summary.Skipped, summary.Unverified)
	fmt.Fprintf(&b, "- Effects: RESTORED %d, COMPENSATED %d, LEFT_OVER %d, IRREVERSIBLE %d\n\n",
		summary.Effects.Restored, summary.Effects.Compensated,
		summary.Effects.LeftOver, summary.Effects.Irreversible)
	b.WriteString("## Sources\n\n")
	b.WriteString("| Source | Target | Mode | Passed | Failed | Skipped | Unverified |\n")
	b.WriteString("| --- | --- | --- | ---: | ---: | ---: | ---: |\n")
	for _, s := range summary.Sources {
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %d | %d | %d |\n",
			mdCell(s.Source), mdCell(s.Target), mdCell(s.Mode),
			s.Passed, s.Failed, s.Skipped, s.Unverified)
	}
	b.WriteString("\n## Failures\n\n")
	if len(summary.Failures) == 0 {
		b.WriteString("No failures or unverified phases.\n")
	}
	for _, f := range summary.Failures {
		fmt.Fprintf(&b, "- **%s** %s (%s)", f.Status, mdCell(firstNonEmpty(f.Phase, f.Target, f.Source)), f.Source)
		if f.EffectClass != "" {
			fmt.Fprintf(&b, " [%s]", f.EffectClass)
		}
		if f.Detail != "" {
			fmt.Fprintf(&b, ": %s", mdCell(f.Detail))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.Join(strings.Fields(s), " ")
}
