package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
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
		runs            int
		resetCmd        string
		resetAfter      bool
		maxFailRate     float64
		envFile         string
		traceOut        string
		quiet           bool
		verbose         bool
	)
	cmd := &cobra.Command{
		Use:   "score",
		Short: "Score an AI agent task from 0-100 on sandbox cleanliness",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if quiet && verbose {
				return errors.New("--quiet and --verbose cannot be used together")
			}
			if err := verify.ValidateMultiRunOptions(runs, maxFailRate); err != nil {
				return err
			}
			trace, err := openTrace(traceOut)
			if err != nil {
				return err
			}
			defer trace.close()
			fileEnv, err := loadEnvFile(envFile)
			if err != nil {
				return err
			}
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

			if runs > 1 {
				mr, err := verify.RunMultiTrials(cmd.Context(), verify.MultiRunOptions{
					Runs:        runs,
					ResetCmd:    resetCmd,
					ResetAfter:  resetAfter,
					MaxFailRate: maxFailRate,
					Timeout:     timeout,
					Name:        "sagad.score",
					WarnWriter:  cmd.ErrOrStderr(),
				}, func(ctx context.Context, runIndex, _ int, trialEnv []string) (verify.TrialSummary, error) {
					r, rErr := trace.score(ctx, verify.ScoreOptions{
						ProbeCmd:        probeCmd,
						TaskCmd:         taskCmd,
						ControlProbeCmd: controlProbeCmd,
						IgnoreFields:    ignoreFields,
						ExpectedDiff:    expectedDiff,
						MinScore:        minScore,
						Timeout:         timeout,
						ExtraEnv:        append(append([]string(nil), fileEnv...), trialEnv...),
					})
					if rErr != nil {
						return verify.TrialSummary{RunIndex: runIndex, Status: "ERROR", ExitCode: 1, Diff: rErr.Error()}, rErr
					}
					scoreVal := r.Score
					status := "PASS"
					var failedPhases []string
					if !r.Passed {
						status = "FAIL"
						if len(r.ControlDiffs) > 0 {
							failedPhases = append(failedPhases, "CONTROL_PROBE_DRIFT")
						}
						if len(r.ResidualDiffs) > 0 {
							failedPhases = append(failedPhases, "RESIDUAL_STATE_DRIFT")
						}
						if len(failedPhases) == 0 {
							failedPhases = append(failedPhases, "SCORE_BELOW_MIN")
						}
					}
					return verify.TrialSummary{
						RunIndex:     runIndex,
						Status:       status,
						DurationMs:   r.DurationMs,
						FailedPhases: failedPhases,
						Score:        &scoreVal,
						Diff:         r.DirtySummary,
					}, nil
				})
				if err != nil {
					return err
				}
				if verbose {
					writeVerboseMultiRun(cmd.ErrOrStderr(), mr)
				}
				if reportOut != "" {
					jb, err := mr.FormatJSON()
					if err != nil {
						return err
					}
					if err := os.WriteFile(filepath.Clean(reportOut), jb, 0o600); err != nil {
						return fmt.Errorf("write report-out %s: %w", reportOut, err)
					}
				}
				if junitOut != "" {
					xb, err := mr.FormatJUnit()
					if err != nil {
						return err
					}
					cleanJUnit := filepath.Clean(junitOut)
					if mkErr := os.MkdirAll(filepath.Dir(cleanJUnit), 0o750); mkErr != nil {
						return fmt.Errorf("prepare junit dir %s: %w", cleanJUnit, mkErr)
					}
					if err := os.WriteFile(cleanJUnit, xb, 0o600); err != nil {
						return fmt.Errorf("write junit %s: %w", junitOut, err)
					}
				}
				switch strings.ToLower(strings.TrimSpace(format)) {
				case "json":
					jb, err := mr.FormatJSON()
					if err != nil {
						return err
					}
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(jb))
				default:
					if quiet {
						_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %d/%d score runs passed\n", mr.Verdict, mr.PassedRuns, mr.TotalRuns)
						break
					}
					_, _ = fmt.Fprint(cmd.OutOrStdout(), mr.FormatText())
				}
				if ec := mr.ExitCode(); ec != 0 {
					return &exitCodeError{
						code: ec,
						err:  fmt.Errorf("multi-run score %s: %d/%d runs failed (%.1f%% > max %.1f%%)", mr.Verdict, mr.FailedRuns, mr.TotalRuns, mr.FailRate*100, mr.MaxFailRate*100),
					}
				}
				return nil
			}

			rep, err := trace.score(cmd.Context(), verify.ScoreOptions{
				ProbeCmd:        probeCmd,
				TaskCmd:         taskCmd,
				ControlProbeCmd: controlProbeCmd,
				IgnoreFields:    ignoreFields,
				ExpectedDiff:    expectedDiff,
				MinScore:        minScore,
				Timeout:         timeout,
				ExtraEnv:        fileEnv,
			})
			if err != nil {
				return err
			}
			if verbose {
				writeVerboseScore(cmd.ErrOrStderr(), rep)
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
				if quiet {
					status := "PASS"
					if !rep.Passed {
						status = "FAIL"
					}
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "score: %s %d/%d\n", status, rep.Score, rep.MinScore)
					break
				}
				_, _ = fmt.Fprint(cmd.OutOrStdout(), rep.FormatText())
			}

			if !rep.Passed {
				return &exitCodeError{
					code: 2,
					err:  errors.New(redact.Scrub(rep.DirtySummary)),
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
	cmd.Flags().IntVar(&runs, "runs", 1, "Number of repeated score trials to execute (>= 1)")
	cmd.Flags().StringVar(&resetCmd, "reset", "", "Optional fixture reset command executed before each trial")
	cmd.Flags().BoolVar(&resetAfter, "reset-after", false, "Run --reset once after the final trial completes")
	cmd.Flags().Float64Var(&maxFailRate, "max-fail-rate", 0.0, "Maximum allowed fraction of failed runs (0.0 to 1.0)")
	cmd.Flags().StringVar(&traceOut, "trace-out", "", "Write OpenTelemetry (OTLP/JSON lines) spans for each run to this file")
	cmd.Flags().StringVar(&envFile, "env-file", "", "Path to KEY=VALUE env file for probe/task subprocesses (blank lines and # comments ignored; variables already set in the environment take precedence; values are never printed)")
	cmd.Flags().BoolVar(&quiet, "quiet", false, "Print only a summary and errors for text output")
	cmd.Flags().BoolVar(&verbose, "verbose", false, "Emit redacted JSON diagnostic events to stderr")
	_ = cmd.MarkFlagRequired("probe")
	_ = cmd.MarkFlagRequired("task")
	cmd.AddCommand(newScoreCompareCmd())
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
