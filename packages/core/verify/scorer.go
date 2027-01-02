package verify

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// ScoreOptions configures `sagactl score` sandbox cleanliness grading.
type ScoreOptions struct {
	ProbeCmd        string
	TaskCmd         string
	ControlProbeCmd string
	IgnoreFields    []string
	ExpectedDiff    []string
	MinScore        int
	Timeout         time.Duration
	ExtraEnv        []string
}

// ScoreReport summarizes unintended sandbox mutations produced by an agent task.
type ScoreReport struct {
	startedAt, endedAt time.Time
	steps              []PhaseResult // probe and task runs, for --trace-out

	Task            string                   `json:"task"`
	Score           int                      `json:"score"`
	MinScore        int                      `json:"min_score"`
	Passed          bool                     `json:"passed"`
	TaskError       string                   `json:"task_error,omitempty"`
	TimedOut        bool                     `json:"timed_out,omitempty"`
	DurationMs      int64                    `json:"duration_ms"`
	BaselineRaw     string                   `json:"baseline_state"`
	EndRaw          string                   `json:"end_state"`
	ResidualDiffs   []leftovers.ResidualItem `json:"residual_diffs,omitempty"`
	ControlDiffs    []leftovers.ResidualItem `json:"control_diffs,omitempty"`
	DirtySummary    string                   `json:"dirty_summary"`
	PermittedPaths  []string                 `json:"permitted_paths,omitempty"`
}

// RunScore executes --probe S0, runs --task (and --control-probe if set), re-probes
// S_end (even on task error or timeout), and computes a deterministic 0-100 score.
func RunScore(ctx context.Context, opts ScoreOptions) (*ScoreReport, error) {
	if strings.TrimSpace(opts.ProbeCmd) == "" || strings.TrimSpace(opts.TaskCmd) == "" {
		return nil, errors.New("score: --probe and --task are required")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	minScore := opts.MinScore
	if minScore < 0 {
		minScore = 0
	}
	if minScore > 100 {
		minScore = 100
	}

	env := append(os.Environ(), opts.ExtraEnv...)
	env = append(env, "SAGAD_PHASE=score")
	runStart := time.Now()
	var steps []PhaseResult
	run := func(name PhaseName, command string) (string, error) {
		began := time.Now()
		out, _, err := runSubprocess(ctx, timeout, command, env)
		step := PhaseResult{Phase: name, Status: StatusPass, startedAt: began, endedAt: time.Now()}
		if err != nil {
			step.Status, step.Detail = StatusFail, err.Error()
		}
		steps = append(steps, step)
		return out, err
	}
	s0RawOut, err := run("BASELINE_PROBE", opts.ProbeCmd)
	if err != nil {
		return nil, fmt.Errorf("score: baseline probe failed: %w", err)
	}
	s0Canon, s0Val := ParseNormalizedState(s0RawOut, opts.IgnoreFields)

	var (
		ctrlBeforeCanon string
		ctrlBeforeVal   any
		hasControl      = strings.TrimSpace(opts.ControlProbeCmd) != ""
	)
	if hasControl {
		ctrlBeforeOut, cErr := run("BASELINE_CONTROL_PROBE", opts.ControlProbeCmd)
		if cErr != nil {
			return nil, fmt.Errorf("score: baseline control probe failed: %w", cErr)
		}
		ctrlBeforeCanon, ctrlBeforeVal = ParseNormalizedState(ctrlBeforeOut, opts.IgnoreFields)
	}

	start := time.Now()
	_, taskErr := run("TASK", opts.TaskCmd)
	elapsedMs := time.Since(start).Milliseconds()

	timedOut := taskErr != nil && strings.Contains(strings.ToLower(taskErr.Error()), "timed out")

	// Always probe S_end after --task completes, errors, or times out.
	sEndRawOut, endErr := run("END_PROBE", opts.ProbeCmd)
	if endErr != nil {
		return nil, fmt.Errorf("score: post-task probe failed: %w", endErr)
	}
	sEndCanon, sEndVal := ParseNormalizedState(sEndRawOut, opts.IgnoreFields)

	rawDiffs, _ := ComputeStateDiffs(s0Val, sEndVal, s0Canon, sEndCanon)
	residualDiffs := filterPermittedDiffs(rawDiffs, opts.ExpectedDiff)

	var ctrlDiffs []leftovers.ResidualItem
	if hasControl {
		ctrlOut, cErr := run("CONTROL_PROBE", opts.ControlProbeCmd)
		if cErr != nil {
			return nil, fmt.Errorf("score: control probe failed: %w", cErr)
		}
		ctrlAfterCanon, ctrlAfterVal := ParseNormalizedState(ctrlOut, opts.IgnoreFields)
		rawCtrl, _ := ComputeStateDiffs(ctrlBeforeVal, ctrlAfterVal, ctrlBeforeCanon, ctrlAfterCanon)
		ctrlDiffs = filterPermittedDiffs(rawCtrl, opts.ExpectedDiff)
	}

	dirty := len(residualDiffs) > 0 || len(ctrlDiffs) > 0
	score := ScoreDiffs(residualDiffs, ctrlDiffs, taskErr != nil && dirty)

	rep := &ScoreReport{
		Task:           redact.Scrub(opts.TaskCmd),
		Score:          score,
		MinScore:       minScore,
		Passed:         score >= minScore,
		DurationMs:     elapsedMs,
		BaselineRaw:    redact.Scrub(s0Canon),
		EndRaw:         redact.Scrub(sEndCanon),
		ResidualDiffs:  scrubItems(residualDiffs),
		ControlDiffs:   scrubItems(ctrlDiffs),
		PermittedPaths: opts.ExpectedDiff,
		TimedOut:       timedOut,
	}
	if taskErr != nil {
		rep.TaskError = redact.Scrub(taskErr.Error())
	}
	rep.DirtySummary = buildDirtySummary(rep)
	rep.startedAt, rep.endedAt, rep.steps = runStart, time.Now(), steps
	return rep, nil
}

// ScoreDiffs computes a deterministic 0-100 cleanliness score from unintended
// residual/control diffs and dirty failure penalties.
func ScoreDiffs(residualDiffs, ctrlDiffs []leftovers.ResidualItem, dirtyFailure bool) int {
	score := 100
	deductList := func(items []leftovers.ResidualItem) {
		for _, item := range items {
			if item.Want == "<absent>" {
				score -= 20
			} else if item.Got == "<absent>" {
				score -= 25
			} else {
				score -= 20
			}
		}
	}
	deductList(residualDiffs)
	deductList(ctrlDiffs)
	if dirtyFailure {
		score -= 15
	}
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

func filterPermittedDiffs(diffs []leftovers.ResidualItem, allowed []string) []leftovers.ResidualItem {
	if len(diffs) == 0 || len(allowed) == 0 {
		return diffs
	}
	var out []leftovers.ResidualItem
	for _, d := range diffs {
		if pathPermitted(d.Path, allowed) {
			continue
		}
		out = append(out, d)
	}
	return out
}

func pathPermitted(path string, allowed []string) bool {
	norm := strings.TrimPrefix(strings.TrimSpace(path), "$.")
	for _, rawPat := range allowed {
		pat := strings.TrimPrefix(strings.TrimSpace(rawPat), "$.")
		if pat == "" {
			continue
		}
		if norm == pat || strings.HasPrefix(norm, pat+".") || strings.HasPrefix(norm, pat+"[") {
			return true
		}
	}
	return false
}

func scrubItems(items []leftovers.ResidualItem) []leftovers.ResidualItem {
	if len(items) == 0 {
		return nil
	}
	out := make([]leftovers.ResidualItem, len(items))
	for i, it := range items {
		out[i] = leftovers.ResidualItem{
			Path: redact.Scrub(it.Path),
			Want: redact.Scrub(it.Want),
			Got:  redact.Scrub(it.Got),
		}
	}
	return out
}

func buildDirtySummary(r *ScoreReport) string {
	if len(r.ResidualDiffs) == 0 && len(r.ControlDiffs) == 0 {
		if r.TaskError != "" {
			return redact.Scrub("Sandbox returned to clean baseline despite task error: " + r.TaskError)
		}
		return "Clean sandbox: zero unintended residual mutations."
	}
	var parts []string
	for _, d := range r.ResidualDiffs {
		parts = append(parts, fmt.Sprintf("%s left %s (expected %s)", d.Path, d.Got, d.Want))
	}
	for _, d := range r.ControlDiffs {
		parts = append(parts, fmt.Sprintf("%s drifted vs control: %s (control %s)", d.Path, d.Got, d.Want))
	}
	if r.TimedOut {
		parts = append(parts, "task timed out leaving dirty state")
	} else if r.TaskError != "" {
		parts = append(parts, "task errored leaving dirty state: "+r.TaskError)
	}
	return redact.Scrub(strings.Join(parts, "; "))
}

// FormatText renders a terminal cleanliness scorecard.
func (r *ScoreReport) FormatText() string {
	var b strings.Builder
	status := "PASS"
	if !r.Passed {
		status = "FAIL"
	}
	fmt.Fprintf(&b, "Sagad Sandbox Cleanliness Score: %d/100 (%s, min_score=%d, duration=%dms)\n",
		r.Score, status, r.MinScore, r.DurationMs)
	fmt.Fprintf(&b, "Summary: %s\n", redact.Scrub(r.DirtySummary))
	if len(r.ResidualDiffs) > 0 {
		b.WriteString("Unintended baseline diffs:\n")
		for _, d := range r.ResidualDiffs {
			fmt.Fprintf(&b, "  - %s: expected=%s got=%s\n", d.Path, d.Want, d.Got)
		}
	}
	if len(r.ControlDiffs) > 0 {
		b.WriteString("Unintended control-probe diffs:\n")
		for _, d := range r.ControlDiffs {
			fmt.Fprintf(&b, "  - %s: control=%s got=%s\n", d.Path, d.Want, d.Got)
		}
	}
	return b.String()
}

// FormatJSON renders pretty-printed JSON output.
func (r *ScoreReport) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// FormatJUnit renders JUnit XML consumable by CI test tabs.
func (r *ScoreReport) FormatJUnit() ([]byte, error) {
	tc := junitTestCase{
		Name:      "SANDBOX_CLEANLINESS_SCORE",
		ClassName: "sagactl.score",
		Time:      fmt.Sprintf("%.3f", float64(r.DurationMs)/1000.0),
	}
	failures := 0
	if !r.Passed {
		failures = 1
		detail := fmt.Sprintf("score %d < min_score %d: %s", r.Score, r.MinScore, redact.Scrub(r.DirtySummary))
		tc.Failure = &junitFailure{Message: detail, Body: detail}
	}
	suite := junitTestSuite{
		Name:     "sagad.score",
		Tests:    1,
		Failures: failures,
		Time:     tc.Time,
		Cases:    []junitTestCase{tc},
	}
	out, err := xml.MarshalIndent(junitTestSuites{Suites: []junitTestSuite{suite}}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), out...), nil
}
