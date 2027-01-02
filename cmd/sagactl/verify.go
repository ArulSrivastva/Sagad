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

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/verify"
	"github.com/spf13/cobra"
)

func newVerifyCmd() *cobra.Command {
	var (
		manifestPath     string
		traceOut         string
		suitePath        string
		chainPath        string
		trials           int
		reportOut        string
		inputPath        string
		targetURL        string
		postgresDSN      string
		stripeTestKeyEnv string
		driftHook        string
		guardSetupHook   string
		compensationRule string
		mcpURL           string
		mcpCmd           string
		mcpEnv           []string
		mcpInheritEnv    bool
		actionTool       string
		undoTool         string
		probeTool        string
		probeCmd         string
		actCmd           string
		undoCmd          string
		controlProbeCmd  string
		concurrentActCmd string
		leftoversOut     string
		junitOut         string
		sarifOut         string
		ignoreFieldsRaw  string
		settleMs         int
		cmdTimeout       time.Duration
		torture          bool
		seed             int64
		stamp            bool
		asJSON           bool
		asMarkdown       bool
		asJUnit          bool
		dryRun           bool
		quiet            bool
		verbose          bool
		runs             int
		repeatUndo       int
		resetCmd         string
		faultUpstream    string
		recordPath       string
		replayPath       string
		resetAfter       bool
		maxFailRate      float64
		envFile          string
		concurrency      int
		watchFiles       string
		filterPhasesRaw  []string
		skipPhasesRaw    []string
	)

	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Run the deterministic 6-phase fault-injection contract verifier",
		RunE: func(cmd *cobra.Command, _ []string) (returnErr error) {
			var sarifReports []*verify.Report
			sarifReady := false
			hasScript := probeCmd != "" || actCmd != "" || undoCmd != ""
			hasManifest := manifestPath != ""
			hasMCP := mcpURL != "" || mcpCmd != ""
			if repeatUndo < 1 {
				return fmt.Errorf("--repeat-undo must be >= 1, got %d", repeatUndo)
			}
			if cmd.Flags().Changed("repeat-undo") {
				if suitePath != "" {
					return errors.New("--repeat-undo is not supported with --suite")
				}
				if chainPath != "" {
					return errors.New("--repeat-undo is not supported with --chain")
				}
				if hasManifest {
					return errors.New("--repeat-undo is not supported with --manifest")
				}
				if hasMCP {
					return errors.New("--repeat-undo is not supported with --mcp-url/--mcp-cmd")
				}
				if !hasScript {
					return errors.New("--repeat-undo is only supported in script mode (--probe/--act/--undo)")
				}
			}
			if quiet && verbose {
				return errors.New("--quiet and --verbose cannot be used together")
			}
			if cmd.Flags().Changed("trials") {
				if chainPath == "" {
					return errors.New("--trials requires --chain")
				}
				if trials < 1 {
					return fmt.Errorf("--trials must be >= 1, got %d", trials)
				}
			} else if chainPath != "" && cmd.Flags().Changed("seed") {
				return errors.New("--seed with --chain requires --trials")
			}
			if watchFiles != "" && !dryRun {
				return runVerifyWatch(cmd, watchFiles)
			}
			trace, err := openTrace(traceOut)
			if err != nil {
				return err
			}
			defer trace.close()
			if err := verify.ValidateMultiRunOptions(runs, maxFailRate); err != nil {
				return err
			}
			if concurrency < 1 {
				return fmt.Errorf("--concurrency must be >= 1, got %d", concurrency)
			}
			if concurrency > 1 && suitePath == "" {
				return errors.New("--concurrency requires --suite")
			}
			filterPhases, err := verify.ParsePhaseFlags(filterPhasesRaw)
			if err != nil {
				return err
			}
			skipPhases, err := verify.ParsePhaseFlags(skipPhasesRaw)
			if err != nil {
				return err
			}
			if _, err := verify.NewPhaseFilter(filterPhases, skipPhases); err != nil {
				return err
			}
			var fileEnv []string
			if !dryRun {
				fileEnv, err = loadEnvFile(envFile)
				if err != nil {
					return err
				}
			}
			defer func() {
				if sarifReady {
					if err := writeVerifySARIF(sarifOut, sarifReports, fileEnv...); err != nil {
						returnErr = err
					}
				}
			}()
			if suitePath != "" && envFile != "" {
				return errors.New("--env-file is not supported with --suite")
			}
			if recordPath != "" || replayPath != "" {
				switch {
				case recordPath != "" && replayPath != "":
					return errors.New("--record and --replay are mutually exclusive")
				case suitePath != "" || chainPath != "" || runs > 1:
					return errors.New("--record/--replay cannot be combined with --suite, --chain or --runs")
				case replayPath != "" && stamp:
					return errors.New("--stamp needs a live target, not --replay")
				}
			}

			if suitePath != "" {
				if dryRun {
					return runVerifyDryRun(cmd, verify.PlanOptions{SuitePath: suitePath, Options: verify.Options{FilterPhases: filterPhases, SkipPhases: skipPhases}}, asJSON, quiet)
				}
				sr, err := verify.RunSuiteWithOptions(cmd.Context(), suitePath, "", verify.SuiteRunOptions{
					FilterPhases: filterPhases,
					SkipPhases:   skipPhases,
					Concurrency:  concurrency,
				})
				if err != nil {
					return err
				}
				if verbose {
					for _, entry := range sr.Entries {
						writeVerboseLog(cmd.ErrOrStderr(), map[string]any{
							"event": "suite_target", "name": entry.Name,
							"driver": entry.Driver, "verdict": entry.Verdict,
							"error": entry.Error,
						})
						if entry.Report != nil {
							writeVerboseVerify(cmd.ErrOrStderr(), entry.Report)
						}
					}
				}
				if sarifOut != "" {
					for _, entry := range sr.Entries {
						if entry.Report != nil {
							sarifReports = append(sarifReports, entry.Report)
						} else if entry.Error != "" {
							sarifReports = append(sarifReports, sarifExecutionError(entry.Name, entry.Error))
						}
					}
					sarifReady = true
				}
				md := sr.FormatMarkdown()
				if reportOut != "" {
					if err := os.WriteFile(filepath.Clean(reportOut), []byte(md), 0o600); err != nil {
						return fmt.Errorf("write report-out %s: %w", reportOut, err)
					}
				}
				switch {
				case asJSON:
					b, err := sr.FormatJSON()
					if err != nil {
						return err
					}
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				case quiet:
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "verify suite: %d targets, passed=%t\n", len(sr.Entries), sr.AllPassed)
				default:
					_, _ = fmt.Fprint(cmd.OutOrStdout(), md)
				}
				if err := trace.suite(sr); err != nil {
					return err
				}
				if !sr.AllPassed {
					return &exitCodeError{
						code: 2,
						err:  errors.New("verify suite failed: one or more targets did not pass"),
					}
				}
				return nil
			}

			inputMap := map[string]any{}
			if inputPath != "" && !dryRun {
				clean := filepath.Clean(inputPath)
				root, err := os.OpenRoot(filepath.Dir(clean))
				if err != nil {
					return fmt.Errorf("open input dir: %w", err)
				}
				raw, readErr := root.ReadFile(filepath.Base(clean))
				_ = root.Close()
				if readErr != nil {
					return fmt.Errorf("read input file: %w", readErr)
				}
				if err := json.Unmarshal(raw, &inputMap); err != nil {
					return fmt.Errorf("parse input json: %w", err)
				}
			}

			modeCount := 0
			if hasScript {
				modeCount++
			}
			if hasManifest {
				modeCount++
			}
			if hasMCP {
				modeCount++
			}
			if modeCount > 1 {
				return errors.New("script mode (--probe/--act/--undo), --manifest, and --mcp-url/--mcp-cmd are mutually exclusive")
			}
			if envFile != "" && !hasScript {
				return errors.New("--env-file is only supported in script mode (--probe/--act/--undo) for verify")
			}
			if faultUpstream != "" && !hasScript {
				return errors.New("--fault-proxy-upstream requires script mode (--probe/--act/--undo)")
			}
			if mcpURL != "" && mcpCmd != "" {
				return errors.New("--mcp-url and --mcp-cmd are mutually exclusive (choose Streamable HTTP or stdio)")
			}
			var ignoreFields []string
			if ignoreFieldsRaw != "" {
				for _, f := range strings.Split(ignoreFieldsRaw, ",") {
					if t := strings.TrimSpace(f); t != "" {
						ignoreFields = append(ignoreFields, t)
					}
				}
			}

			opts := verify.Options{
				ManifestPath:     manifestPath,
				ChainPath:        chainPath,
				ChainTrials:      trials,
				Input:            inputMap,
				TargetURL:        targetURL,
				PostgresDSN:      postgresDSN,
				StripeTestKeyEnv: stripeTestKeyEnv,
				DriftHook:        driftHook,
				GuardSetupHook:   guardSetupHook,
				CompensationRule: compensationRule,
				MCPURL:           mcpURL,
				MCPCmd:           mcpCmd,
				MCPEnv:           mcpEnv,
				MCPInheritEnv:    mcpInheritEnv,
				ActionTool:       actionTool,
				UndoTool:         undoTool,
				ProbeTool:        probeTool,
				ProbeCmd:         probeCmd,
				ActCmd:           actCmd,
				UndoCmd:          undoCmd,
				ControlProbeCmd:  controlProbeCmd,
				ConcurrentActCmd: concurrentActCmd,
				IgnoreFields:     ignoreFields,
				ExtraEnv:         fileEnv,
				SettleMs:         settleMs,
				Timeout:          cmdTimeout,
				Torture:          torture,
				Seed:             seed,

				FaultProxyUpstream: faultUpstream,
				RecordCassette:     recordPath,
				ReplayCassette:     replayPath,
				FilterPhases:       filterPhases,
				SkipPhases:         skipPhases,
			}
			switch {
			case chainPath != "":
				opts.Mode = verify.ModeChain
			case hasScript:
				opts.Mode = verify.ModeScript
				opts.RepeatUndo = repeatUndo
			case hasMCP:
				opts.Mode = verify.ModeMCP
			case hasManifest:
				opts.Mode = verify.ModeManifest
			default:
				return errors.New("specify --probe/--act/--undo (script mode), --manifest <path.yaml>, --chain <path.yaml>, --mcp-url <url>, or --mcp-cmd <command>")
			}

			if dryRun {
				return runVerifyDryRun(cmd, verify.PlanOptions{Options: opts, Runs: runs, ResetCmd: resetCmd, ResetAfter: resetAfter}, asJSON, quiet)
			}
			if runs > 1 {
				mr, err := verify.RunMultiTrials(cmd.Context(), verify.MultiRunOptions{
					Runs:        runs,
					ResetCmd:    resetCmd,
					ResetAfter:  resetAfter,
					MaxFailRate: maxFailRate,
					Timeout:     cmdTimeout,
					Name:        "sagad.verify",
					WarnWriter:  cmd.ErrOrStderr(),
				}, func(ctx context.Context, runIndex, _ int, trialEnv []string) (verify.TrialSummary, error) {
					runOpts := opts
					runOpts.ExtraEnv = append(append([]string(nil), fileEnv...), trialEnv...)
					r, rErr := trace.verify(ctx, runOpts)
					if sarifOut != "" {
						if r != nil {
							sarifReports = append(sarifReports, r)
						} else if rErr != nil {
							sarifReports = append(sarifReports, sarifExecutionError("verify", rErr.Error()))
						}
					}
					if rErr != nil {
						return verify.TrialSummary{RunIndex: runIndex, Status: "ERROR", ExitCode: 1, Diff: rErr.Error()}, rErr
					}
					var failedPhases []string
					var firstDiff string
					for _, p := range r.Phases {
						if p.Status == verify.StatusFail || p.Status == verify.StatusUnverified {
							failedPhases = append(failedPhases, string(p.Phase))
							if firstDiff == "" {
								firstDiff = p.Detail
							}
						}
					}
					status := "PASS"
					if !r.AllPassed {
						status = "FAIL"
					}
					return verify.TrialSummary{
						RunIndex:     runIndex,
						Status:       status,
						DurationMs:   r.DurationMs,
						FailedPhases: failedPhases,
						Diff:         firstDiff,
					}, nil
				})
				sarifReady = true
				if err != nil {
					sarifReports = append(sarifReports, sarifExecutionError("verify", err.Error()))
					return err
				}
				if verbose {
					writeVerboseMultiRun(cmd.ErrOrStderr(), mr)
				}
				if reportOut != "" {
					if err := os.WriteFile(filepath.Clean(reportOut), []byte(mr.FormatMarkdown()), 0o600); err != nil {
						return fmt.Errorf("write report-out %s: %w", reportOut, err)
					}
				}
				if junitOut != "" {
					jb, jErr := mr.FormatJUnit()
					if jErr != nil {
						return fmt.Errorf("format junit-out: %w", jErr)
					}
					cleanJUnit := filepath.Clean(junitOut)
					if mkErr := os.MkdirAll(filepath.Dir(cleanJUnit), 0o750); mkErr != nil {
						return fmt.Errorf("prepare junit-out dir %s: %w", cleanJUnit, mkErr)
					}
					if jErr := os.WriteFile(cleanJUnit, jb, 0o600); jErr != nil {
						return fmt.Errorf("write junit-out %s: %w", junitOut, jErr)
					}
				}
				switch {
				case asJSON:
					b, err := mr.FormatJSON()
					if err != nil {
						return err
					}
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				case asJUnit:
					b, err := mr.FormatJUnit()
					if err != nil {
						return err
					}
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				case asMarkdown:
					_, _ = fmt.Fprint(cmd.OutOrStdout(), mr.FormatMarkdown())
				case quiet:
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %d/%d verify runs passed\n", mr.Verdict, mr.PassedRuns, mr.TotalRuns)
				default:
					_, _ = fmt.Fprint(cmd.OutOrStdout(), mr.FormatText())
				}
				if ec := mr.ExitCode(); ec != 0 {
					return &exitCodeError{
						code: ec,
						err:  fmt.Errorf("multi-run verify %s: %d/%d runs failed (%.1f%% > max %.1f%%)", mr.Verdict, mr.FailedRuns, mr.TotalRuns, mr.FailRate*100, mr.MaxFailRate*100),
					}
				}
				return nil
			}

			if runs > 1 {
				mr, err := verify.RunMultiTrials(cmd.Context(), verify.MultiRunOptions{
					Runs:        runs,
					ResetCmd:    resetCmd,
					ResetAfter:  resetAfter,
					MaxFailRate: maxFailRate,
					Timeout:     cmdTimeout,
					Name:        "sagad.verify",
					WarnWriter:  cmd.ErrOrStderr(),
				}, func(ctx context.Context, runIndex, _ int, trialEnv []string) (verify.TrialSummary, error) {
					runOpts := opts
					runOpts.ExtraEnv = append([]string(nil), trialEnv...)
					r, rErr := trace.verify(ctx, runOpts)
					if sarifOut != "" {
						if r != nil {
							sarifReports = append(sarifReports, r)
						} else if rErr != nil {
							sarifReports = append(sarifReports, sarifExecutionError("verify", rErr.Error()))
						}
					}
					if rErr != nil {
						return verify.TrialSummary{RunIndex: runIndex, Status: "ERROR", ExitCode: 1, Diff: rErr.Error()}, rErr
					}
					var failedPhases []string
					var firstDiff string
					for _, p := range r.Phases {
						if p.Status == verify.StatusFail || p.Status == verify.StatusUnverified {
							failedPhases = append(failedPhases, string(p.Phase))
							if firstDiff == "" {
								firstDiff = p.Detail
							}
						}
					}
					status := "PASS"
					if !r.AllPassed {
						status = "FAIL"
					}
					return verify.TrialSummary{
						RunIndex:     runIndex,
						Status:       status,
						DurationMs:   r.DurationMs,
						FailedPhases: failedPhases,
						Diff:         firstDiff,
					}, nil
				})
				sarifReady = true
				if err != nil {
					sarifReports = append(sarifReports, sarifExecutionError("verify", err.Error()))
					return err
				}
				if reportOut != "" {
					if err := os.WriteFile(filepath.Clean(reportOut), []byte(mr.FormatMarkdown()), 0o600); err != nil {
						return fmt.Errorf("write report-out %s: %w", reportOut, err)
					}
				}
				if junitOut != "" {
					jb, jErr := mr.FormatJUnit()
					if jErr != nil {
						return fmt.Errorf("format junit-out: %w", jErr)
					}
					cleanJUnit := filepath.Clean(junitOut)
					if mkErr := os.MkdirAll(filepath.Dir(cleanJUnit), 0o750); mkErr != nil {
						return fmt.Errorf("prepare junit-out dir %s: %w", cleanJUnit, mkErr)
					}
					if jErr := os.WriteFile(cleanJUnit, jb, 0o600); jErr != nil {
						return fmt.Errorf("write junit-out %s: %w", junitOut, jErr)
					}
				}
				switch {
				case asJSON:
					b, err := mr.FormatJSON()
					if err != nil {
						return err
					}
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				case asJUnit:
					b, err := mr.FormatJUnit()
					if err != nil {
						return err
					}
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				case asMarkdown:
					_, _ = fmt.Fprint(cmd.OutOrStdout(), mr.FormatMarkdown())
				default:
					_, _ = fmt.Fprint(cmd.OutOrStdout(), mr.FormatText())
				}
				if ec := mr.ExitCode(); ec != 0 {
					return &exitCodeError{
						code: ec,
						err:  fmt.Errorf("multi-run verify %s: %d/%d runs failed (%.1f%% > max %.1f%%)", mr.Verdict, mr.FailedRuns, mr.TotalRuns, mr.FailRate*100, mr.MaxFailRate*100),
					}
				}
				return nil
			}

			report, err := trace.verify(cmd.Context(), opts)
			if sarifOut != "" {
				if report != nil {
					sarifReports = append(sarifReports, report)
				} else if err != nil {
					sarifReports = append(sarifReports, sarifExecutionError("verify", err.Error()))
				}
				sarifReady = true
			}
			if err != nil {
				return err
			}
			if verbose {
				writeVerboseVerify(cmd.ErrOrStderr(), report)
			}

			if reportOut != "" {
				if err := os.WriteFile(filepath.Clean(reportOut), []byte(report.FormatMarkdown()), 0o600); err != nil {
					return fmt.Errorf("write report-out %s: %w", reportOut, err)
				}
			}
			if leftoversOut != "" && report.Leftovers != nil {
				loJSON, loErr := report.Leftovers.FormatJSON()
				if loErr != nil {
					return fmt.Errorf("format leftovers JSON: %w", loErr)
				}
				if err := os.WriteFile(filepath.Clean(leftoversOut), loJSON, 0o600); err != nil {
					return fmt.Errorf("write leftovers-out %s: %w", leftoversOut, err)
				}
			}
			if junitOut != "" {
				jb, jErr := report.FormatJUnit()
				if jErr != nil {
					return fmt.Errorf("format junit-out: %w", jErr)
				}
				cleanJUnit := filepath.Clean(junitOut)
				if mkErr := os.MkdirAll(filepath.Dir(cleanJUnit), 0o750); mkErr != nil {
					return fmt.Errorf("prepare junit-out dir %s: %w", cleanJUnit, mkErr)
				}
				if jErr := os.WriteFile(cleanJUnit, jb, 0o600); jErr != nil {
					return fmt.Errorf("write junit-out %s: %w", junitOut, jErr)
				}
			}
			switch {
			case asJSON:
				b, err := report.FormatJSON()
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
			case asJUnit:
				b, err := report.FormatJUnit()
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
			case asMarkdown:
				_, _ = fmt.Fprint(cmd.OutOrStdout(), report.FormatMarkdown())
			case quiet:
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "verify: %d passed, %d failed, %d skipped, %d unverified\n", report.Passed, report.Failed, report.Skipped, report.Unverified)
			default:
				_, _ = fmt.Fprint(cmd.OutOrStdout(), report.FormatTable())
			}

			if !report.AllPassed {
				return &exitCodeError{
					code: 2,
					err:  fmt.Errorf("verify failed: %d phase(s) failed", report.Failed),
				}
			}
			if stamp && manifestPath != "" {
				hash, stampErr := ocs.StampManifestFile(manifestPath, time.Now())
				if stampErr != nil {
					return stampErr
				}
				if !asJSON {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "STAMPED %s sha256=%s\n", manifestPath, hash)
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&manifestPath, "manifest", "", "Path to OCS v0.1 YAML manifest (manifest mode)")
	cmd.Flags().StringVar(&suitePath, "suite", "", "Path to multi-API verification suite YAML file")
	cmd.Flags().IntVar(&concurrency, "concurrency", 1, "Number of --suite targets to verify in parallel; targets sharing sandbox records can interfere")
	cmd.Flags().StringVar(&chainPath, "chain", "", "Path to a multi-step chain YAML file: crash, lost answer, and drift between every two steps, then rollback")
	cmd.Flags().StringVar(&reportOut, "report-out", "", "Optional path to write Markdown suite report")
	cmd.Flags().BoolVar(&stamp, "stamp", false, "Stamp manifest annotations with verification-status=verified and SHA-256 on full pass")
	cmd.Flags().StringVar(&inputPath, "input", "", "Path to JSON file containing sample tool arguments")
	cmd.Flags().StringVar(&targetURL, "target-url", "", "Override HTTP target base URL (e.g., local mock server)")
	cmd.Flags().StringVar(&postgresDSN, "postgres-dsn", "", "PostgreSQL DSN for postgres manifests")
	cmd.Flags().StringVar(&stripeTestKeyEnv, "stripe-test-key-env", "STRIPE_TEST_KEY", "Env var containing Stripe test-mode API key")
	cmd.Flags().StringVar(&driftHook, "drift-hook", "", "Optional command run out-of-band to simulate drift during CONCURRENT_DRIFT_CAS")
	cmd.Flags().StringVar(&guardSetupHook, "guard-setup-hook", "", "Optional command run to place live target into a reversibilityGuard-blocking state during GUARD_OR_GATE_BOUNDARY")
	cmd.Flags().StringVar(&compensationRule, "compensation-rule", "", "Optional net-zero / compensating-entry predicate (e.g. '$.net_balance == 0 && $.has_reversal == true') accepted as COMPENSATED when S2 != S0")
	cmd.Flags().StringVar(&mcpURL, "mcp-url", "", "Standalone upstream MCP endpoint URL (mcp mode, Streamable HTTP)")
	cmd.Flags().StringVar(&mcpCmd, "mcp-cmd", "", "Standalone stdio MCP server command to spawn, e.g. 'npx -y @modelcontextprotocol/server-filesystem /tmp' (mcp mode)")
	cmd.Flags().StringArrayVar(&mcpEnv, "mcp-env", nil, "Explicit KEY=VALUE env entry for --mcp-cmd server (repeatable; host secrets are not inherited by default)")
	cmd.Flags().BoolVar(&mcpInheritEnv, "mcp-inherit-env", false, "Explicitly allow --mcp-cmd server to inherit the full host environment (including secrets)")
	cmd.Flags().StringVar(&actionTool, "action-tool", "", "Action tool name (mcp mode)")
	cmd.Flags().StringVar(&undoTool, "undo-tool", "", "Undo tool name (mcp mode)")
	cmd.Flags().StringVar(&probeTool, "probe-tool", "", "Optional read-only probe tool name (mcp mode)")
	cmd.Flags().StringVar(&probeCmd, "probe", "", "Read-only state probe command printing JSON or text to stdout (script mode)")
	cmd.Flags().StringVar(&actCmd, "act", "", "Forward mutation command receiving SAGAD_CALL_KEY and SAGAD_PHASE (script mode)")
	cmd.Flags().StringVar(&undoCmd, "undo", "", "Undo command receiving SAGAD_CALL_KEY, SAGAD_PHASE, and SAGAD_ACT_STDOUT (script mode)")
	cmd.Flags().StringVar(&controlProbeCmd, "control-probe", "", "Optional untouched control target probe command asserted unchanged (C2 == C0) after undo (script mode)")
	cmd.Flags().StringVar(&concurrentActCmd, "concurrent-act", "", "Optional concurrent Agent B mutation command for CONCURRENT_AGENT_SURVIVAL (script mode)")
	cmd.Flags().BoolVar(&torture, "torture", false, "Run extra nastier torture checks (LATE_UNDO_REPLAY, ODD_INPUTS_AND_CHAINS, MIDFLIGHT_PERMISSION_REVOKE)")
	cmd.Flags().BoolVar(&torture, "nastier", false, "Alias for --torture")
	cmd.Flags().Int64Var(&seed, "seed", 1, "Deterministic PRNG seed for ODD_INPUTS_AND_CHAINS, or of the first --trials trial")
	cmd.Flags().IntVar(&trials, "trials", 0, "With --chain: run this many trials with a random step order and fault, seeded --seed, --seed+1, ...")
	cmd.Flags().StringVar(&leftoversOut, "leftovers-out", "", "Optional path to write JSON Leftovers Report when residual state or side-effects remain")
	cmd.Flags().StringVar(&sarifOut, "sarif-out", "", "Optional path to write SARIF 2.1.0 findings alongside stdout output")
	cmd.Flags().StringVar(&junitOut, "junit-out", "", "Optional path to write JUnit XML report alongside stdout output")
	cmd.Flags().StringVar(&ignoreFieldsRaw, "ignore-fields", "", "Comma-separated JSON keys or dot-paths to ignore during S0/S1/S2 comparison (script mode)")
	cmd.Flags().IntVar(&settleMs, "settle-ms", 0, "Wait milliseconds before probing S1/S2 for eventually consistent APIs (script mode)")
	cmd.Flags().DurationVar(&cmdTimeout, "timeout", 30*time.Second, "Per-command execution timeout (script mode)")
	cmd.Flags().StringVar(&faultUpstream, "fault-proxy-upstream", "", "Upstream base URL to front with a fault proxy exported as SAGAD_FAULT_PROXY_URL (script mode)")
	cmd.Flags().StringVar(&recordPath, "record", "", "Write the target's HTTP answers, with secrets scrubbed, to this cassette file (manifest or script mode)")
	cmd.Flags().StringVar(&replayPath, "replay", "", "Verify offline against a cassette written by --record; any unmatched request fails the run")
	cmd.Flags().StringVar(&envFile, "env-file", "", "Path to KEY=VALUE env file for script-mode subprocesses (blank lines and # comments ignored; variables already set in the environment take precedence; values are never printed)")
	cmd.Flags().StringVar(&watchFiles, "watch-files", "", "Glob pattern to poll for changes; re-runs verification (debounced) when matching files change, until Ctrl+C")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit machine-readable JSON report")
	cmd.Flags().BoolVar(&asMarkdown, "markdown", false, "Emit GitHub PR comment / step summary markdown report")
	cmd.Flags().BoolVar(&asJUnit, "junit", false, "Emit JUnit XML report for CI test tabs")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print the redacted execution plan without running hooks, probes, subprocesses, network, DB, or writes")
	cmd.Flags().BoolVar(&quiet, "quiet", false, "Print only a summary and errors for text output")
	cmd.Flags().BoolVar(&verbose, "verbose", false, "Emit redacted JSON diagnostic events to stderr")
	cmd.Flags().IntVar(&runs, "runs", 1, "Number of repeated verification trials to execute (>= 1)")
	cmd.Flags().IntVar(&repeatUndo, "repeat-undo", 2, "Total sequential undo calls during the happy-path and idempotent undo phase (>= 1; script mode only)")
	cmd.Flags().StringVar(&resetCmd, "reset", "", "Optional fixture reset command executed before each trial")
	cmd.Flags().BoolVar(&resetAfter, "reset-after", false, "Run --reset once after the final trial completes")
	cmd.Flags().Float64Var(&maxFailRate, "max-fail-rate", 0.0, "Maximum allowed fraction of failed runs (0.0 to 1.0)")
	cmd.Flags().StringArrayVar(&filterPhasesRaw, "filter-phase", nil, "Run only the specified fault phase name(s) (repeatable or comma-separated, e.g. HAPPY_PATH_ROUNDTRIP,CLIENT_RETRY_DEDUP)")
	cmd.Flags().StringArrayVar(&skipPhasesRaw, "skip-phase", nil, "Skip the specified fault phase name(s) (repeatable or comma-separated, e.g. CONCURRENT_DRIFT_CAS,GUARD_OR_GATE_BOUNDARY)")

	// A chain file describes its steps completely, so a flag for a single tool would be ignored.
	for _, single := range []string{
		"suite", "manifest", "stamp", "input", "target-url", "postgres-dsn", "stripe-test-key-env",
		"drift-hook", "guard-setup-hook", "compensation-rule", "mcp-url", "mcp-cmd", "mcp-env", "mcp-inherit-env",
		"action-tool", "undo-tool", "probe-tool",
		"probe", "act", "undo", "control-probe", "concurrent-act", "torture", "nastier",
		"ignore-fields", "settle-ms", "timeout", "fault-proxy-upstream",
		"filter-phase", "skip-phase",
	} {
		cmd.MarkFlagsMutuallyExclusive("chain", single)
	}
	cmd.Flags().StringVar(&traceOut, "trace-out", "", "Write OpenTelemetry (OTLP/JSON lines) spans for each run to this file")
	cmd.MarkFlagsMutuallyExclusive("stamp", "filter-phase")
	cmd.MarkFlagsMutuallyExclusive("stamp", "skip-phase")
	return cmd
}
