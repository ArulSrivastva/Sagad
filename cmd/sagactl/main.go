package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sagad-io/sagad/packages/core/ledger"
	"github.com/sagad-io/sagad/packages/core/ocs"
	"github.com/sagad-io/sagad/packages/core/registry"
	"github.com/sagad-io/sagad/packages/core/sim"
	"github.com/spf13/cobra"
)

// Version is overridden at link time via -ldflags "-X main.Version=...".
var Version = "v0.1.0-alpha"

type validateReport struct {
	FilesChecked int                   `json:"files_checked"`
	Valid        bool                  `json:"valid"`
	Errors       []ocs.ValidationError `json:"errors,omitempty"`
}

func versionString() string {
	return fmt.Sprintf("sagactl %s", Version)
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
	root.AddCommand(newAddCmd())
	root.AddCommand(newPlanCmd())
	root.AddCommand(newFuzzCmd())
	return root
}

func newValidateCmd() *cobra.Command {
	var asJSON bool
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
				_, errs := ocs.ValidateFile(f)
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
	return cmd
}

func newAddCmd() *cobra.Command {
	var regSource string
	var outDir string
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
	var tracePath, manifestsDir, seedPath, dbPath string
	var asJSON bool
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
			store, cleanup, err := openSimStore(ctx, dbPath)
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
	cmd.Flags().StringVar(&dbPath, "db", "", "Optional SQLite ledger path (defaults to temp DB)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit machine-readable JSON plan report")
	_ = cmd.MarkFlagRequired("trace")
	_ = cmd.MarkFlagRequired("manifests")
	return cmd
}

func newFuzzCmd() *cobra.Command {
	var tracePath, manifestsDir, seedPath string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "fuzz",
		Short: "Run deterministic adversarial blast-radius fuzz scenarios",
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
			store, cleanup, err := openSimStore(ctx, "")
			if err != nil {
				return err
			}
			defer cleanup()

			fuzzer := sim.NewFuzzer(store, manifests)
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
	cmd.Flags().StringVar(&tracePath, "trace", "", "Path to JSONL tool-call trace file")
	cmd.Flags().StringVar(&manifestsDir, "manifests", "", "Directory containing validated OCS v0.1 manifests")
	cmd.Flags().StringVar(&seedPath, "seed", "", "Optional JSON file seeding initial overlay state")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit machine-readable JSON scorecard")
	_ = cmd.MarkFlagRequired("trace")
	_ = cmd.MarkFlagRequired("manifests")
	return cmd
}

func openSimStore(ctx context.Context, dbPath string) (ledger.LedgerStore, func(), error) {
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
		if _, hasJSON := hasJSONFlag(args); !hasJSON {
			_, _ = fmt.Fprintln(stderr, err)
		}
		return 1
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
