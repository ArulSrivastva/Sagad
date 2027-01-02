package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/mcpfuzz"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/registry"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/sim"
	"github.com/spf13/cobra"
)

// Version is overridden at link time via -ldflags "-X main.Version=...".
var Version = "dev"

type validateReport struct {
	FilesChecked int                   `json:"files_checked"`
	Valid        bool                  `json:"valid"`
	Errors       []ocs.ValidationError `json:"errors,omitempty"`
}

func versionString() string {
	v := Version
	if v == "" || v == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			v = bi.Main.Version
		} else {
			v = "dev"
		}
	}
	return fmt.Sprintf("sagactl %s", v)
}

func newRootCmd(stdout, stderr io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:           "sagactl",
		Short:         "Operator CLI for Sagad transactional agent execution",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)

	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print sagactl version",
		Run: func(cmd *cobra.Command, _ []string) {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), versionString())
		},
	})

	root.AddCommand(newValidateCmd())
	root.AddCommand(newVerifyCmd())
	root.AddCommand(newDemoCmd())
	root.AddCommand(newDraftCmd())
	root.AddCommand(newAddCmd())
	root.AddCommand(newPlanCmd())
	root.AddCommand(newFuzzCmd())
	root.AddCommand(newAuditCmd())
	root.AddCommand(newRunsCmd())
	root.AddCommand(newDiffCmd())
	root.AddCommand(newApproveCmd())
	root.AddCommand(newRejectCmd())
	root.AddCommand(newRollbackCmd())
	root.AddCommand(newDLQCmd())
	root.AddCommand(newWatchCmd())
	root.AddCommand(newPRCommentCmd())
	root.AddCommand(newScoreCmd())
	root.AddCommand(newReportCmd())
	root.AddCommand(newToolCmd())
	root.AddCommand(newInitCmd())
	root.InitDefaultCompletionCmd()
	return root
}

func newValidateCmd() *cobra.Command {
	var asJSON, strict bool
	cmd := &cobra.Command{
		Use:   "validate <path...>",
		Short: "Validate OCS v0.1 YAML manifests against schema and static security lints",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			files, err := collectManifestFiles(args)
			if err != nil {
				return err
			}
			if len(files) == 0 {
				report := validateReport{
					FilesChecked: 0,
					Valid:        false,
					Errors: []ocs.ValidationError{{
						File:    strings.Join(args, ","),
						Code:    "NO_MANIFESTS",
						Message: "no .yaml or .yml manifest files found",
					}},
				}
				return emitValidateReport(cmd.OutOrStdout(), report, asJSON)
			}

			var allErrs []ocs.ValidationError
			for _, f := range files {
				m, errs := ocs.ValidateFile(f)
				if len(errs) == 0 {
					if warning := ocs.DriftWarning(m); warning != "" {
						_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "WARN %s: %s\n", f, warning)
					}
				}
				if strict && len(errs) == 0 && m != nil && m.Spec.Reversibility != ocs.ReversibilityReadOnly {
					if vErr := ocs.CheckManifestVerified(m); vErr != nil {
						errs = append(errs, ocs.ValidationError{
							File:    f,
							Code:    "UNVERIFIED_MANIFEST",
							Message: vErr.Error(),
						})
					}
				}
				if len(errs) > 0 {
					allErrs = append(allErrs, errs...)
					if !asJSON {
						for _, ve := range errs {
							_, _ = fmt.Fprintf(cmd.OutOrStdout(), "FAIL %s\n", ve.Error())
						}
					}
				} else if !asJSON {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "OK %s\n", f)
				}
			}

			report := validateReport{
				FilesChecked: len(files),
				Valid:        len(allErrs) == 0,
				Errors:       allErrs,
			}
			if asJSON {
				return emitValidateReport(cmd.OutOrStdout(), report, true)
			}
			if !report.Valid {
				return fmt.Errorf("validation failed with %d error(s)", len(allErrs))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit machine-readable JSON validation report")
	cmd.Flags().BoolVar(&strict, "strict", false, "Fail if any non-read-only manifest is unverified or modified after stamping")
	return cmd
}

func newAddCmd() *cobra.Command {
	var regSource, outDir string
	cmd := &cobra.Command{
		Use:   "add <pack>",
		Short: "Install a SHA-256 and OCS v0.1 verified compensator pack",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := registry.NewClient(nil)
			installed, err := client.InstallPack(cmd.Context(), regSource, args[0], outDir)
			if err != nil {
				return err
			}
			for _, m := range installed {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "INSTALLED %s sha256=%s -> %s\n", m.Name, m.SHA256, m.Path)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&regSource, "registry", "", "Registry HTTPS URL or local directory path")
	cmd.Flags().StringVar(&outDir, "out", "compensators", "Destination directory for verified manifests")
	_ = cmd.MarkFlagRequired("registry")
	return cmd
}

func newPlanCmd() *cobra.Command {
	var tracePath, manifestsDir, seedPath, dbPath, policyPath, keyEnv, keyFile string
	var asJSON, livePreflight, allowPrivate bool
	cmd := &cobra.Command{
		Use:   "plan",
		Short: "Simulate an agent JSONL trace against an in-memory Copy-on-Write overlay",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			manifests, err := sim.LoadManifestDir(manifestsDir)
			if err != nil {
				return err
			}
			trace, err := sim.LoadTraceFile(tracePath)
			if err != nil {
				return err
			}
			seed, err := sim.LoadSeedFile(seedPath)
			if err != nil {
				return err
			}
			cfg := policy.DefaultFailClosedPolicy()
			if policyPath != "" {
				cfg, err = policy.LoadFile(policyPath)
				if err != nil {
					return err
				}
			}
			pe, err := policy.NewEngine(cfg, manifests)
			if err != nil {
				return err
			}
			signingKey, err := resolveSigningKey(keyEnv, keyFile, true, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			rec, err := audit.NewChainRecorder(signingKey)
			if err != nil {
				return err
			}
			store, cleanup, err := openLedgerStore(ctx, dbPath)
			if err != nil {
				return err
			}
			defer cleanup()

			ov := sim.NewStateOverlay()
			for k, fields := range seed {
				for f, v := range fields {
					ov.Seed(k, f, v)
				}
			}
			eng, err := sim.NewShadowEngine(store, manifests, ov)
			if err != nil {
				return err
			}
			eng.WithPolicyEngine(pe).WithAuditRecorder(rec)
			if livePreflight {
				compRunner := runner.NewRunner(runner.EnvSecretProvider{})
				compRunner.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: allowPrivate}))
				compRunner.RegisterDriver(ocs.DriverMCP, runner.NewMCPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: allowPrivate}))
				pgDriver := runner.NewPostgresDriverManager()
				defer pgDriver.Close()
				compRunner.RegisterDriver(ocs.DriverPostgres, pgDriver)
				if err := eng.SeedFromLivePreflight(ctx, compRunner, trace); err != nil {
					return err
				}
			}

			report, err := eng.RunPlan(ctx, "shadow_plan", trace)
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(report)
			}
			_, _ = fmt.Fprint(cmd.OutOrStdout(), report.FormatDiff())
			return nil
		},
	}
	cmd.Flags().StringVar(&tracePath, "trace", "", "Path to JSONL tool-call trace file")
	cmd.Flags().StringVar(&manifestsDir, "manifests", "", "Directory containing validated OCS v0.1 manifests")
	cmd.Flags().StringVar(&seedPath, "seed", "", "Optional JSON file seeding initial overlay state")
	cmd.Flags().StringVar(&dbPath, "db", "", "Optional SQLite ledger path or postgres:// DSN")
	cmd.Flags().StringVar(&policyPath, "policy", "", "Optional sagad.policy.yaml file")
	cmd.Flags().StringVar(&keyEnv, "signing-key-env", "SAGAD_AUDIT_KEY", "Environment variable containing the >=32-byte HMAC signing key")
	cmd.Flags().StringVar(&keyFile, "signing-key-file", "", "File containing the >=32-byte HMAC signing key")
	cmd.Flags().BoolVar(&livePreflight, "live-preflight", false, "Query real read-only preflight endpoints to seed before-states (never runs forward/compensate)")
	cmd.Flags().BoolVar(&allowPrivate, "allow-private-network", false, "Allow private/loopback preflight URLs when using --live-preflight (local dev/tests only)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit machine-readable JSON plan report")
	_ = cmd.MarkFlagRequired("trace")
	_ = cmd.MarkFlagRequired("manifests")
	return cmd
}

func newFuzzCmd() *cobra.Command {
	var tracePath, manifestsDir, seedFlag, keyEnv, keyFile string
	var asJSON bool
	var mcpURL, actionTool, probeTool, undoTool, probeArgsRaw, undoArgsRaw string
	var maxCases int
	var allowPrivate bool
	cmd := &cobra.Command{
		Use:   "fuzz",
		Short: "Run deterministic adversarial blast-radius or MCP tool contract fuzz",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			if mcpURL != "" {
				if tracePath != "" || manifestsDir != "" {
					return errors.New("--mcp-url cannot be combined with --trace or --manifests")
				}
				seed := int64(1)
				if strings.TrimSpace(seedFlag) != "" {
					parsed, err := strconv.ParseInt(strings.TrimSpace(seedFlag), 10, 64)
					if err != nil {
						return fmt.Errorf("invalid --seed value %q: must be an integer in --mcp-url mode", seedFlag)
					}
					seed = parsed
				}
				probeArgs, err := parseJSONObjectFlag("--probe-args", probeArgsRaw)
				if err != nil {
					return err
				}
				undoArgs, err := parseJSONObjectFlag("--undo-args", undoArgsRaw)
				if err != nil {
					return err
				}
				report, err := mcpfuzz.Run(ctx, mcpfuzz.Options{
					MCPURL:       mcpURL,
					Seed:         seed,
					MaxCases:     maxCases,
					ActionTool:   actionTool,
					ProbeTool:    probeTool,
					UndoTool:     undoTool,
					ProbeArgs:    probeArgs,
					UndoArgs:     undoArgs,
					AllowPrivate: allowPrivate,
				})
				if err != nil {
					return err
				}
				if asJSON {
					enc := json.NewEncoder(cmd.OutOrStdout())
					enc.SetIndent("", "  ")
					_ = enc.Encode(report)
				} else {
					_, _ = fmt.Fprint(cmd.OutOrStdout(), report.FormatTable())
				}
				if !report.AllPassed {
					return fmt.Errorf("MCP contract fuzz failed (%d/%d passed)", report.Passed, report.Total)
				}
				return nil
			}
			if tracePath == "" || manifestsDir == "" {
				return errors.New("specify --mcp-url for MCP contract fuzzing, or both --trace and --manifests for simulation fuzzing")
			}
			manifests, err := sim.LoadManifestDir(manifestsDir)
			if err != nil {
				return err
			}
			trace, err := sim.LoadTraceFile(tracePath)
			if err != nil {
				return err
			}
			seed, err := sim.LoadSeedFile(seedFlag)
			if err != nil {
				return err
			}
			signingKey, err := resolveSigningKey(keyEnv, keyFile, true, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			store, cleanup, err := openLedgerStore(ctx, "")
			if err != nil {
				return err
			}
			defer cleanup()

			fuzzer := sim.NewFuzzer(store, manifests).WithAuditSigningKey(signingKey)
			card, err := fuzzer.Run(ctx, trace, seed)
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				_ = enc.Encode(card)
			} else {
				_, _ = fmt.Fprint(cmd.OutOrStdout(), card.FormatTable())
			}
			if !card.AllPassed {
				return fmt.Errorf("fuzz scorecard failed (%d/%d passed)", card.PassedCount, card.TotalCount)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&tracePath, "trace", "", "Path to JSONL tool-call trace file (simulation mode)")
	cmd.Flags().StringVar(&manifestsDir, "manifests", "", "Directory containing validated OCS v0.1 manifests (simulation mode)")
	cmd.Flags().StringVar(&seedFlag, "seed", "", "Deterministic integer seed (--mcp-url mode) or JSON seed file path (simulation mode)")
	cmd.Flags().StringVar(&keyEnv, "signing-key-env", "SAGAD_AUDIT_KEY", "Environment variable containing the >=32-byte HMAC signing key")
	cmd.Flags().StringVar(&keyFile, "signing-key-file", "", "File containing the >=32-byte HMAC signing key")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit machine-readable JSON scorecard")
	cmd.Flags().StringVar(&mcpURL, "mcp-url", "", "Upstream MCP Streamable HTTP endpoint to contract-fuzz")
	cmd.Flags().IntVar(&maxCases, "max-cases", 50, "Maximum number of mutated calls (bounded, max 1000)")
	cmd.Flags().StringVar(&actionTool, "action-tool", "", "Limit MCP fuzzing to one tool name from tools/list")
	cmd.Flags().StringVar(&probeTool, "probe-tool", "", "Paired read-only probe tool (overrides tool _meta undo contract)")
	cmd.Flags().StringVar(&undoTool, "undo-tool", "", "Paired rollback/undo tool (overrides tool _meta undo contract)")
	cmd.Flags().StringVar(&probeArgsRaw, "probe-args", "", "JSON object of arguments for the probe tool")
	cmd.Flags().StringVar(&undoArgsRaw, "undo-args", "", "JSON object of arguments for the undo tool (defaults to mutated arguments)")
	cmd.Flags().BoolVar(&allowPrivate, "allow-private-network", false, "Allow loopback/private MCP targets (local tests only)")
	return cmd
}

func parseJSONObjectFlag(name, raw string) (map[string]any, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("invalid %s JSON object: %w", name, err)
	}
	return out, nil
}

func newAuditCmd() *cobra.Command {
	auditCmd := &cobra.Command{
		Use:   "audit",
		Short: "Verify tamper-evident audit chains and export signed accountability receipts",
	}
	auditCmd.AddCommand(newAuditVerifyCmd())
	auditCmd.AddCommand(newAuditExportCmd())
	return auditCmd
}

func newAuditVerifyCmd() *cobra.Command {
	var dbPath, keyEnv, keyFile, expectedHeadHash, anchorFile string
	var flags adminConnFlags
	cmd := &cobra.Command{
		Use:   "verify <run_id>",
		Short: "Verify HMAC-SHA256 audit hash chain integrity (offline --db or remote --admin-addr)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			// Remote mode when --db is omitted and --admin-addr is set.
			if dbPath == "" && cmd.Flags().Changed("admin-addr") {
				rCtx, cancel, cc, client, err := flags.dial(ctx)
				if err != nil {
					return err
				}
				defer cancel()
				defer func() { _ = cc.Close() }()

				resp, err := client.VerifyAudit(rCtx, &gateway.VerifyAuditRequest{RunID: args[0]})
				if err != nil {
					return err
				}
				if resp.Valid && expectedHeadHash != "" && resp.HeadHash != expectedHeadHash {
					resp.Valid = false
					resp.FailureReason = fmt.Sprintf("head hash %s != expected %s", resp.HeadHash, expectedHeadHash)
				}
				if flags.asJSON {
					_ = writeJSON(cmd.OutOrStdout(), resp)
				} else if resp.Valid {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "OK: %d audit_events verified for %s (head=%s)\n", resp.EventCount, resp.RunID, resp.HeadHash)
				} else {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "FAIL: %s broken at seq %d (%s)\n", resp.RunID, resp.FirstBrokenSeq, resp.FailureReason)
				}
				if !resp.Valid {
					return fmt.Errorf("audit verification failed at seq %d", resp.FirstBrokenSeq)
				}
				return nil
			}
			if dbPath == "" {
				return errors.New("specify either --db <path-or-dsn> (offline) or --admin-addr <addr> (remote)")
			}

			key, err := resolveSigningKey(keyEnv, keyFile, false, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			store, cleanup, err := openLedgerStore(ctx, dbPath)
			if err != nil {
				return err
			}
			defer cleanup()

			vr, err := audit.VerifyRun(ctx, store, key, args[0])
			if err == nil && vr.Valid && expectedHeadHash != "" && vr.HeadHash != expectedHeadHash {
				vr.Valid = false
				vr.FailureReason = fmt.Sprintf("head hash %s != expected %s", vr.HeadHash, expectedHeadHash)
			}
			if err == nil && vr.Valid && anchorFile != "" {
				cps, loadErr := audit.LoadAnchorCheckpoints(anchorFile, args[0])
				if loadErr != nil {
					return loadErr
				}
				if len(cps) == 0 {
					return fmt.Errorf("audit: no anchor checkpoint found for run %s in %s", args[0], anchorFile)
				}
				latest := cps[len(cps)-1]
				if anchorErr := audit.VerifyAgainstAnchor(key, vr, latest); anchorErr != nil {
					vr.Valid = false
					vr.FailureReason = anchorErr.Error()
				}
			}
			if flags.asJSON && vr != nil {
				_ = writeJSON(cmd.OutOrStdout(), vr)
			}
			if err != nil {
				return err
			}
			if !flags.asJSON {
				if vr.Valid {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "OK: %d audit_events verified for %s (head=%s)\n", vr.EventCount, vr.RunID, vr.HeadHash)
				} else {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "FAIL: %s broken at seq %d (%s)\n", vr.RunID, vr.FirstBrokenSeq, vr.FailureReason)
				}
			}
			if !vr.Valid {
				return fmt.Errorf("audit verification failed at seq %d (%s)", vr.FirstBrokenSeq, vr.FailureReason)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite ledger path or postgres:// DSN (offline mode)")
	cmd.Flags().StringVar(&keyEnv, "signing-key-env", "SAGAD_AUDIT_KEY", "Environment variable containing the >=32-byte HMAC signing key")
	cmd.Flags().StringVar(&keyFile, "signing-key-file", "", "File containing the >=32-byte HMAC signing key")
	cmd.Flags().StringVar(&expectedHeadHash, "expected-head-hash", "", "Fail if verified head hash does not match this expected hex digest")
	cmd.Flags().StringVar(&anchorFile, "anchor-file", "", "Off-server JSONL audit anchor file to detect ledger truncation or forking")
	flags.bind(cmd)
	return cmd
}

func newAuditExportCmd() *cobra.Command {
	var dbPath, keyEnv, keyFile, outPath string
	cmd := &cobra.Command{
		Use:   "export <run_id>",
		Short: "Export a portable HMAC-SHA256 signed accountability receipt",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			key, err := resolveSigningKey(keyEnv, keyFile, false, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			store, cleanup, err := openLedgerStore(ctx, dbPath)
			if err != nil {
				return err
			}
			defer cleanup()

			receipt, err := audit.ExportReceipt(ctx, store, key, args[0])
			if err != nil {
				return err
			}
			b, err := json.MarshalIndent(receipt, "", "  ")
			if err != nil {
				return err
			}
			if outPath == "" {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return err
			}
			clean := filepath.Clean(outPath)
			root, err := os.OpenRoot(filepath.Dir(clean))
			if err != nil {
				return err
			}
			defer func() { _ = root.Close() }()
			if err := root.WriteFile(filepath.Base(clean), append(b, '\n'), 0o600); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "EXPORTED %s -> %s\n", receipt.RunID, clean)
			return nil
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite ledger path or postgres:// DSN")
	cmd.Flags().StringVar(&keyEnv, "signing-key-env", "SAGAD_AUDIT_KEY", "Environment variable containing the >=32-byte HMAC signing key")
	cmd.Flags().StringVar(&keyFile, "signing-key-file", "", "File containing the >=32-byte HMAC signing key")
	cmd.Flags().StringVar(&outPath, "out", "", "Output JSON path for signed receipt (stdout if empty)")
	_ = cmd.MarkFlagRequired("db")
	return cmd
}

// resolveSigningKey reads the HMAC key strictly from a file or environment variable
// (never a raw CLI flag so secrets cannot leak into shell history or process args).
func resolveSigningKey(envName, keyFile string, allowEphemeral bool, stderr io.Writer) ([]byte, error) {
	if keyFile != "" {
		clean := filepath.Clean(keyFile)
		root, err := os.OpenRoot(filepath.Dir(clean))
		if err != nil {
			return nil, fmt.Errorf("open signing key dir: %w", err)
		}
		defer func() { _ = root.Close() }()
		data, err := root.ReadFile(filepath.Base(clean))
		if err != nil {
			return nil, fmt.Errorf("read signing key file: %w", err)
		}
		key := []byte(strings.TrimSpace(string(data)))
		if len(key) < audit.MinSigningKeyBytes {
			return nil, audit.ErrInvalidSigningKey
		}
		return key, nil
	}
	if envName != "" {
		if v := os.Getenv(envName); v != "" {
			key := []byte(v)
			if len(key) < audit.MinSigningKeyBytes {
				return nil, audit.ErrInvalidSigningKey
			}
			return key, nil
		}
	}
	if allowEphemeral {
		key := make([]byte, audit.MinSigningKeyBytes)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintln(stderr, "using ephemeral signing key; set SAGAD_AUDIT_KEY for persistent verification")
		return key, nil
	}
	return nil, fmt.Errorf("audit signing key required: set %s or pass --signing-key-file", envName)
}

func openLedgerStore(ctx context.Context, dbPath string) (ledger.LedgerStore, func(), error) {
	if strings.HasPrefix(dbPath, "postgres://") || strings.HasPrefix(dbPath, "postgresql://") {
		pg, err := ledger.NewPostgresStore(ctx, dbPath)
		if err != nil {
			return nil, nil, err
		}
		if err := pg.MigrateUp(ctx); err != nil {
			_ = pg.Close()
			return nil, nil, err
		}
		return pg, func() { _ = pg.Close() }, nil
	}
	cleanupTemp := false
	if dbPath == "" {
		dir, err := os.MkdirTemp("", "sagactl-sim-*")
		if err != nil {
			return nil, nil, err
		}
		dbPath = filepath.Join(dir, "ledger.db")
		cleanupTemp = true
	}
	store, err := ledger.NewSQLiteStore(ctx, dbPath)
	if err != nil {
		return nil, nil, err
	}
	if err := store.MigrateUp(ctx); err != nil {
		_ = store.Close()
		return nil, nil, err
	}
	cleanup := func() {
		_ = store.Close()
		if cleanupTemp {
			_ = os.RemoveAll(filepath.Dir(dbPath))
		}
	}
	return store, cleanup, nil
}

func emitValidateReport(w io.Writer, report validateReport, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		for _, ve := range report.Errors {
			_, _ = fmt.Fprintf(w, "FAIL %s\n", ve.Error())
		}
	}
	if !report.Valid {
		return fmt.Errorf("validation failed")
	}
	return nil
}

func collectManifestFiles(paths []string) ([]string, error) {
	seen := make(map[string]bool)
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", p, err)
		}
		if !info.IsDir() {
			if !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			if ext == ".yaml" || ext == ".yml" {
				if !seen[path] {
					seen[path] = true
					files = append(files, path)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	return files, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := newRootCmd(stdout, stderr)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		var exitErr *exitCodeError
		code := 1
		if errors.As(err, &exitErr) {
			code = exitErr.code
		}
		if _, hasJSON := hasJSONFlag(args); !hasJSON {
			_, _ = fmt.Fprintln(stderr, err)
		}
		return code
	}
	return 0
}

func hasJSONFlag(args []string) (int, bool) {
	for i, a := range args {
		if a == "--json" || a == "--json=true" {
			return i, true
		}
	}
	return -1, false
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
