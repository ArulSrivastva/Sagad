package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

// writeVerboseLog keeps diagnostics off stdout so JSON and JUnit reports remain
// machine-readable. Every string is scrubbed again at this output boundary.
func writeVerboseLog(w io.Writer, fields map[string]any) {
	b, err := json.Marshal(redact.ScrubAny(fields))
	if err == nil {
		_, _ = fmt.Fprintln(w, string(redact.ScrubBytes(b)))
	}
}

func writeVerboseVerify(w io.Writer, report *verify.Report) {
	for _, phase := range report.Phases {
		writeVerboseLog(w, map[string]any{
			"event": "verify_phase", "phase": string(phase.Phase),
			"status": string(phase.Status), "duration_ms": phase.DurationMs,
			"detail": redact.Scrub(phase.Detail),
		})
	}
	writeVerboseLog(w, map[string]any{
		"event": "verify_summary", "passed": report.Passed,
		"failed": report.Failed, "skipped": report.Skipped,
		"unverified": report.Unverified, "duration_ms": report.DurationMs,
	})
}

func writeVerboseScore(w io.Writer, report *verify.ScoreReport) {
	writeVerboseLog(w, map[string]any{
		"event": "score_summary", "passed": report.Passed,
		"score": report.Score, "min_score": report.MinScore,
		"duration_ms":    report.DurationMs,
		"residual_count": len(report.ResidualDiffs),
		"control_count":  len(report.ControlDiffs),
		"detail":         redact.Scrub(report.DirtySummary),
	})
}

func writeVerboseMultiRun(w io.Writer, report *verify.MultiRunReport) {
	for _, run := range report.Runs {
		writeVerboseLog(w, map[string]any{
			"event": "trial", "run_index": run.RunIndex,
			"status": redact.Scrub(run.Status), "duration_ms": run.DurationMs,
			"failed_phases": run.FailedPhases, "detail": redact.Scrub(run.Diff),
		})
	}
	writeVerboseLog(w, map[string]any{
		"event": "trial_summary", "total_runs": report.TotalRuns,
		"passed_runs": report.PassedRuns, "failed_runs": report.FailedRuns,
		"error_runs": report.ErrorRuns, "verdict": redact.Scrub(report.Verdict),
	})
}
