package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
	"github.com/spf13/cobra"
)

func newScoreCmd() *cobra.Command {
	var (
		probeCmd        string
		taskCmd         string
		controlProbeCmd string
		ignoreFieldsRaw string
		expectedDiffRaw string
		minScore        int
		timeout         time.Duration
		junitOut        string
		reportOut       string
		format          string
	)
	cmd := &cobra.Command{
		Use:   "score",
		Short: "Score an AI agent task from 0-100 on sandbox cleanliness",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var ignoreFields []string
			for _, f := range strings.Split(ignoreFieldsRaw, ",") {
				if t := strings.TrimSpace(f); t != "" {
					ignoreFields = append(ignoreFields, t)
				}
			}
			expectedDiff, err := loadExpectedDiffPaths(expectedDiffRaw)
			if err != nil {
				return err
			}

			rep, err := verify.RunScore(cmd.Context(), verify.ScoreOptions{
				ProbeCmd:        probeCmd,
				TaskCmd:         taskCmd,
				ControlProbeCmd: controlProbeCmd,
				IgnoreFields:    ignoreFields,
				ExpectedDiff:    expectedDiff,
				MinScore:        minScore,
				Timeout:         timeout,
			})
			if err != nil {
				return err
			}

			if reportOut != "" {
				jb, err := rep.FormatJSON()
				if err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Clean(reportOut), jb, 0o600); err != nil {
					return fmt.Errorf("write report-out %s: %w", reportOut, err)
				}
			}
			if junitOut != "" {
				xb, err := rep.FormatJUnit()
				if err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Clean(junitOut), xb, 0o600); err != nil {
					return fmt.Errorf("write junit %s: %w", junitOut, err)
				}
			}

			switch strings.ToLower(strings.TrimSpace(format)) {
			case "json":
				jb, err := rep.FormatJSON()
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(jb))
			default:
				_, _ = fmt.Fprint(cmd.OutOrStdout(), rep.FormatText())
			}

			if !rep.Passed {
				return &exitCodeError{
					code: 2,
					err:  errors.New(rep.DirtySummary),
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&probeCmd, "probe", "", "Read-only probe command printing sandbox state to stdout (required)")
	cmd.Flags().StringVar(&taskCmd, "task", "", "Agent task command to execute and grade (required)")
	cmd.Flags().StringVar(&controlProbeCmd, "control-probe", "", "Optional untouched control probe command compared against post-task state")
	cmd.Flags().StringVar(&ignoreFieldsRaw, "ignore-fields", "", "Comma-separated JSON keys or dot-paths to ignore during diffing")
	cmd.Flags().StringVar(&expectedDiffRaw, "expected-diff", "", "JSON path array or file path listing permitted state changes")
	cmd.Flags().IntVar(&minScore, "min-score", 100, "Minimum passing cleanliness score (0-100)")
	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Minute, "Task and probe execution timeout")
	cmd.Flags().StringVar(&junitOut, "junit", "", "Optional path to write JUnit XML scorecard")
	cmd.Flags().StringVar(&reportOut, "report-out", "", "Optional path to write JSON cleanliness report")
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text or json")
	_ = cmd.MarkFlagRequired("probe")
	_ = cmd.MarkFlagRequired("task")
	return cmd
}

func loadExpectedDiffPaths(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var data []byte
	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		data = []byte(trimmed)
	} else {
		clean := filepath.Clean(trimmed)
		root, err := os.OpenRoot(filepath.Dir(clean))
		if err != nil {
			return nil, fmt.Errorf("open expected-diff dir: %w", err)
		}
		b, readErr := root.ReadFile(filepath.Base(clean))
		_ = root.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read expected-diff %s: %w", trimmed, readErr)
		}
		data = b
	}
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		return arr, nil
	}
	var obj struct {
		AllowedPaths []string `json:"allowed_paths"`
		Paths        []string `json:"paths"`
	}
	if err := json.Unmarshal(data, &obj); err == nil {
		if len(obj.AllowedPaths) > 0 {
			return obj.AllowedPaths, nil
		}
		return obj.Paths, nil
	}
	var kv map[string]any
	if err := json.Unmarshal(data, &kv); err == nil {
		out := make([]string, 0, len(kv))
		for k := range kv {
			out = append(out, k)
		}
		return out, nil
	}
	return nil, fmt.Errorf("invalid --expected-diff JSON: expected string array or object")
}
