package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
	"github.com/spf13/cobra"
)

type scoreComparison struct {
	Report      string  `json:"report"`
	PassRate    float64 `json:"pass_rate"`
	Cleanliness float64 `json:"cleanliness_score"`
	CanaryDrift int     `json:"canary_drift_count"`
	Latency     float64 `json:"latency_ms"`
}

func newScoreCompareCmd() *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "compare REPORT REPORT [REPORT...]",
		Short: "Compare saved JSON score reports",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, paths []string) error {
			return compareScores(cmd.OutOrStdout(), paths, format)
		},
	}
	cmd.Flags().StringVar(&format, "format", "markdown", "Output format: markdown or json")
	return cmd
}

func decodeComparison(data []byte, row *scoreComparison) bool {
	var report struct {
		TotalRuns  int `json:"total_runs"`
		PassedRuns int `json:"passed_runs"`
		Runs       []struct {
			Score        *int     `json:"score"`
			Duration     int64    `json:"duration_ms"`
			FailedPhases []string `json:"failed_phases"`
		} `json:"runs"`
	}
	if json.Unmarshal(data, &report) != nil || report.TotalRuns < 1 || len(report.Runs) != report.TotalRuns || report.PassedRuns < 0 || report.PassedRuns > report.TotalRuns {
		return false
	}
	row.PassRate = 100 * float64(report.PassedRuns) / float64(report.TotalRuns)
	var scored int
	for _, run := range report.Runs {
		row.Latency += float64(run.Duration)
		if run.Score != nil {
			scored++
			row.Cleanliness += float64(*run.Score)
		}
		for _, phase := range run.FailedPhases {
			if phase == "CONTROL_PROBE_DRIFT" {
				row.CanaryDrift++
				break
			}
		}
	}
	if scored == 0 {
		return false
	}
	row.Cleanliness /= float64(scored)
	row.Latency /= float64(report.TotalRuns)
	return true
}

func compareScores(out io.Writer, paths []string, format string) error {
	if format != "markdown" && format != "json" {
		return fmt.Errorf("format must be markdown or json")
	}
	rows := make([]scoreComparison, 0, len(paths))
	for i, path := range paths {
		data, err := os.ReadFile(path) //nolint:gosec // user-supplied report file path on CLI
		if err != nil {
			return fmt.Errorf("cannot read score report %d", i+1)
		}
		var score struct {
			Passed       *bool             `json:"passed"`
			Score        *int              `json:"score"`
			Duration     *int64            `json:"duration_ms"`
			ControlDiffs []json.RawMessage `json:"control_diffs"`
		}
		row := scoreComparison{Report: redact.Scrub(filepath.Base(path))}
		if decodeComparison(data, &row) {
			rows = append(rows, row)
			continue
		}
		if json.Unmarshal(data, &score) != nil || score.Passed == nil || score.Score == nil || score.Duration == nil {
			return fmt.Errorf("invalid score report %d", i+1)
		}
		row.Cleanliness = float64(*score.Score)
		row.CanaryDrift = len(score.ControlDiffs)
		row.Latency = float64(*score.Duration)
		if *score.Passed {
			row.PassRate = 100
		}
		rows = append(rows, row)
	}
	if format == "json" {
		return json.NewEncoder(out).Encode(rows)
	}
	var table strings.Builder
	table.WriteString("| Metric |")
	for _, row := range rows {
		label := strings.NewReplacer("|", "&#124;", "\\", "&#92;", "\n", " ", "\r", " ", "<", "&lt;", ">", "&gt;").Replace(row.Report)
		fmt.Fprintf(&table, " %s |", label)
	}
	table.WriteString("\n| --- |" + strings.Repeat(" ---: |", len(rows)) + "\n")
	for _, metric := range []struct {
		name  string
		value func(scoreComparison) string
	}{
		{"Pass rate", func(r scoreComparison) string { return fmt.Sprintf("%.2f%%", r.PassRate) }},
		{"Cleanliness", func(r scoreComparison) string { return fmt.Sprint(r.Cleanliness) }},
		{"Canary drift", func(r scoreComparison) string { return fmt.Sprint(r.CanaryDrift) }},
		{"Latency (ms)", func(r scoreComparison) string { return fmt.Sprint(r.Latency) }},
	} {
		fmt.Fprintf(&table, "| %s |", metric.name)
		for _, row := range rows {
			fmt.Fprintf(&table, " %s |", metric.value(row))
		}
		table.WriteByte('\n')
	}
	_, err := io.WriteString(out, table.String())
	return err
}
