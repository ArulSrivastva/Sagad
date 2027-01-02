package verify

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// MultiRunOptions configures repeated trial execution with optional fixture resets.
type MultiRunOptions struct {
	Runs        int
	ResetCmd    string
	ResetAfter  bool
	MaxFailRate float64
	Timeout     time.Duration
	Name        string
	WarnWriter  io.Writer
}

// TrialSummary records the outcome of a single trial inside a multi-run sweep.
type TrialSummary struct {
	RunIndex     int      `json:"run_index"`
	Status       string   `json:"status"` // PASS, FAIL, ERROR
	ExitCode     int      `json:"exit_code"`
	DurationMs   int64    `json:"duration_ms"`
	Retries      int      `json:"retries,omitempty"`
	FailedPhases []string `json:"failed_phases,omitempty"`
	Score        *int     `json:"score,omitempty"`
	Diff         string   `json:"diff,omitempty"`
}

// MultiRunReport aggregates statistics across N repeated verify or score trials.
type MultiRunReport struct {
	Name             string         `json:"name,omitempty"`
	TotalRuns        int            `json:"total_runs"`
	PassedRuns       int            `json:"passed_runs"`
	FailedRuns       int            `json:"failed_runs"`
	ErrorRuns        int            `json:"error_runs"`
	FailRate         float64        `json:"fail_rate"`
	MaxFailRate      float64        `json:"max_fail_rate"`
	Verdict          string         `json:"verdict"` // PASS, FAIL, ERROR
	FailureBreakdown map[string]int `json:"failure_breakdown,omitempty"`
	Runs             []TrialSummary `json:"runs"`
}

// ValidateMultiRunOptions enforces valid bounds on --runs and --max-fail-rate.
func ValidateMultiRunOptions(runs int, maxFailRate float64) error {
	if runs < 1 {
		return fmt.Errorf("invalid --runs %d: must be >= 1", runs)
	}
	if maxFailRate < 0.0 || maxFailRate > 1.0 {
		return fmt.Errorf("invalid --max-fail-rate %g: must be between 0.0 and 1.0", maxFailRate)
	}
	return nil
}

// RunMultiTrials executes fn for trials 1..N, running ResetCmd before each trial
// (and optionally once after the final trial). Any reset failure or timeout aborts
// immediately with an error so callers fail closed with exit code 1.
func RunMultiTrials(
	ctx context.Context,
	opts MultiRunOptions,
	fn func(ctx context.Context, runIndex, totalRuns int, trialEnv []string) (TrialSummary, error),
) (*MultiRunReport, error) {
	if err := ValidateMultiRunOptions(opts.Runs, opts.MaxFailRate); err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if opts.Runs > 1 && strings.TrimSpace(opts.ResetCmd) == "" && opts.WarnWriter != nil {
		_, _ = fmt.Fprintln(opts.WarnWriter, "WARN: --runs > 1 without --reset; verify your target starts from clean state each trial")
	}

	rep := &MultiRunReport{
		Name:             redact.Scrub(opts.Name),
		TotalRuns:        opts.Runs,
		MaxFailRate:      opts.MaxFailRate,
		FailureBreakdown: make(map[string]int),
		Runs:             make([]TrialSummary, 0, opts.Runs),
	}

	for i := 1; i <= opts.Runs; i++ {
		trialEnv := []string{
			"SAGAD_RUN_INDEX=" + strconv.Itoa(i),
			"SAGAD_TOTAL_RUNS=" + strconv.Itoa(opts.Runs),
		}
		if strings.TrimSpace(opts.ResetCmd) != "" {
			resetEnv := append(os.Environ(), trialEnv...)
			resetEnv = append(resetEnv, "SAGAD_PHASE=reset")
			if _, stderrStr, err := runSubprocess(ctx, timeout, opts.ResetCmd, resetEnv); err != nil {
				errText := redact.Scrub(err.Error())
				detail := redact.Scrub(strings.TrimSpace(stderrStr))
				if detail != "" && !strings.Contains(errText, detail) {
					return nil, fmt.Errorf("reset command failed before run %d/%d: %s (%s)", i, opts.Runs, errText, detail)
				}
				return nil, fmt.Errorf("reset command failed before run %d/%d: %s", i, opts.Runs, errText)
			}
		}

		start := time.Now()
		trial, err := fn(ctx, i, opts.Runs, trialEnv)
		if trial.RunIndex == 0 {
			trial.RunIndex = i
		}
		if trial.DurationMs == 0 {
			trial.DurationMs = time.Since(start).Milliseconds()
		}
		trial.Diff = redact.Scrub(trial.Diff)

		if err != nil {
			trial.Status = "ERROR"
			trial.ExitCode = 1
			if trial.Diff == "" {
				trial.Diff = redact.Scrub(err.Error())
			}
			rep.ErrorRuns++
			rep.FailureBreakdown["ERROR"]++
			rep.Runs = append(rep.Runs, trial)
			// Abort immediately on infra/probe error so we fail closed with exit 1.
			break
		}

		switch trial.Status {
		case "PASS":
			trial.ExitCode = 0
			rep.PassedRuns++
		case "FAIL":
			trial.ExitCode = 2
			rep.FailedRuns++
			if len(trial.FailedPhases) > 0 {
				for _, p := range trial.FailedPhases {
					rep.FailureBreakdown[p]++
				}
			} else {
				rep.FailureBreakdown["FAIL"]++
			}
		default:
			trial.Status = "ERROR"
			trial.ExitCode = 1
			rep.ErrorRuns++
			rep.FailureBreakdown["ERROR"]++
			rep.Runs = append(rep.Runs, trial)
			rep.finalize()
			return rep, errors.New(trial.Diff)
		}
		rep.Runs = append(rep.Runs, trial)
	}

	if opts.ResetAfter && strings.TrimSpace(opts.ResetCmd) != "" {
		resetEnv := append(os.Environ(),
			"SAGAD_RUN_INDEX="+strconv.Itoa(opts.Runs),
			"SAGAD_TOTAL_RUNS="+strconv.Itoa(opts.Runs),
			"SAGAD_PHASE=reset_after",
		)
		if _, stderrStr, err := runSubprocess(ctx, timeout, opts.ResetCmd, resetEnv); err != nil {
			errText := redact.Scrub(err.Error())
			detail := redact.Scrub(strings.TrimSpace(stderrStr))
			if detail != "" && !strings.Contains(errText, detail) {
				return nil, fmt.Errorf("post-sweep --reset-after failed: %s (%s)", errText, detail)
			}
			return nil, fmt.Errorf("post-sweep --reset-after failed: %s", errText)
		}
	}

	rep.finalize()
	return rep, nil
}

func (r *MultiRunReport) finalize() {
	if r.TotalRuns > 0 {
		r.FailRate = float64(r.FailedRuns) / float64(r.TotalRuns)
	}
	switch {
	case r.ErrorRuns > 0:
		r.Verdict = "ERROR"
	case r.FailRate > r.MaxFailRate:
		r.Verdict = "FAIL"
	default:
		r.Verdict = "PASS"
	}
	if len(r.FailureBreakdown) == 0 {
		r.FailureBreakdown = nil
	}
}

// ExitCode returns the fail-closed CLI exit code:
// 0 = within threshold, 1 = infra/reset/probe error, 2 = fail rate exceeded.
func (r *MultiRunReport) ExitCode() int {
	switch r.Verdict {
	case "ERROR":
		return 1
	case "FAIL":
		return 2
	default:
		return 0
	}
}

// FormatJSON renders the MultiRunReport as indented JSON.
func (r *MultiRunReport) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// FormatText renders a concise, scannable multi-run summary.
func (r *MultiRunReport) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Multi-Run Summary: %d/%d runs failed (%.1f%% fail rate, max allowed %.1f%%) -> %s\n",
		r.FailedRuns, r.TotalRuns, r.FailRate*100, r.MaxFailRate*100, r.Verdict)
	for _, t := range r.Runs {
		if t.Status == "PASS" {
			if t.Score != nil {
				fmt.Fprintf(&b, "  Run %d: PASS (score=%d, %dms)\n", t.RunIndex, *t.Score, t.DurationMs)
			} else {
				fmt.Fprintf(&b, "  Run %d: PASS (%dms)\n", t.RunIndex, t.DurationMs)
			}
		} else {
			label := strings.Join(t.FailedPhases, ", ")
			if label == "" && t.Score != nil {
				label = fmt.Sprintf("score=%d", *t.Score)
			}
			if t.Diff != "" {
				if label != "" {
					fmt.Fprintf(&b, "  Run %d: %s (%dms) — %s (%s)\n", t.RunIndex, t.Status, t.DurationMs, label, t.Diff)
				} else {
					fmt.Fprintf(&b, "  Run %d: %s (%dms) — %s\n", t.RunIndex, t.Status, t.DurationMs, t.Diff)
				}
			} else if label != "" {
				fmt.Fprintf(&b, "  Run %d: %s (%dms) — %s\n", t.RunIndex, t.Status, t.DurationMs, label)
			} else {
				fmt.Fprintf(&b, "  Run %d: %s (%dms)\n", t.RunIndex, t.Status, t.DurationMs)
			}
		}
	}
	if len(r.FailureBreakdown) > 0 {
		b.WriteString("Failure Breakdown:\n")
		keys := make([]string, 0, len(r.FailureBreakdown))
		for k := range r.FailureBreakdown {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			cnt := r.FailureBreakdown[k]
			fmt.Fprintf(&b, "  - %s: %d/%d runs (%.1f%%)\n", k, cnt, r.TotalRuns, (float64(cnt)/float64(r.TotalRuns))*100)
		}
	}
	return b.String()
}

// FormatMarkdown renders a compact Markdown summary for PR comments and CI logs.
func (r *MultiRunReport) FormatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "### Multi-Run Summary: %d/%d runs failed (%.1f%% fail rate, max allowed %.1f%%) -> **%s**\n\n",
		r.FailedRuns, r.TotalRuns, r.FailRate*100, r.MaxFailRate*100, r.Verdict)
	b.WriteString("| Run | Status | Duration | Retries | Detail |\n")
	b.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
	for _, t := range r.Runs {
		detail := ""
		if len(t.FailedPhases) > 0 {
			detail = strings.Join(t.FailedPhases, ", ")
		} else if t.Score != nil {
			detail = fmt.Sprintf("score=%d", *t.Score)
		}
		if t.Diff != "" {
			if detail != "" {
				detail += " — " + t.Diff
			} else {
				detail = t.Diff
			}
		}
		detail = strings.ReplaceAll(detail, "|", "\\|")
		fmt.Fprintf(&b, "| %d | %s | %dms | %d | %s |\n", t.RunIndex, t.Status, t.DurationMs, t.Retries, detail)
	}
	return b.String()
}

// FormatJUnit renders a JUnit XML report with one <testcase> per trial.
func (r *MultiRunReport) FormatJUnit() ([]byte, error) {
	suiteName := r.Name
	if suiteName == "" {
		suiteName = "sagad.multirun"
	}
	var totalMs int64
	totalRetries := 0
	cases := make([]junitTestCase, 0, len(r.Runs))
	for _, t := range r.Runs {
		totalMs += t.DurationMs
		totalRetries += t.Retries
		tc := junitTestCase{
			Name:       fmt.Sprintf("run_%d", t.RunIndex),
			ClassName:  redact.Scrub(suiteName),
			Time:       fmt.Sprintf("%.3f", float64(t.DurationMs)/1000.0),
			DurationMs: t.DurationMs,
			Retries:    t.Retries,
		}
		if t.Status != "PASS" {
			msg := t.Diff
			if msg == "" {
				msg = strings.Join(t.FailedPhases, ", ")
			}
			if msg == "" {
				msg = t.Status
			}
			tc.Failure = &junitFailure{Message: redact.Scrub(msg), Body: redact.Scrub(msg)}
		}
		cases = append(cases, tc)
	}
	suite := junitTestSuite{
		Name:       redact.Scrub(suiteName),
		Tests:      len(cases),
		Failures:   r.FailedRuns + r.ErrorRuns,
		Time:       fmt.Sprintf("%.3f", float64(totalMs)/1000.0),
		DurationMs: totalMs,
		Retries:    totalRetries,
		Cases:      cases,
	}
	out, err := xml.MarshalIndent(junitTestSuites{Suites: []junitTestSuite{suite}}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), out...), nil
}

// FormatJUnitSummary returns a concise single-line summary for multi-run --junit-out output.
func (r *MultiRunReport) FormatJUnitSummary(outPath string) string {
	var totalMs int64
	totalRetries := 0
	for _, t := range r.Runs {
		totalMs += t.DurationMs
		totalRetries += t.Retries
	}
	return fmt.Sprintf("JUnit XML written to %s (%d tests, %d failures, %d retries, %dms)\n",
		outPath, len(r.Runs), r.FailedRuns+r.ErrorRuns, totalRetries, totalMs)
}
