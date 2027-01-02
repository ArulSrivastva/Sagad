package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/verify/pgsnapshot"
	"github.com/ArulSrivastva/Sagad/packages/core/writes"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"
)

func newWritesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "writes",
		Short: "Capture and diff PostgreSQL row writes against an approved baseline",
	}
	cmd.AddCommand(newWritesInstallCmd())
	cmd.AddCommand(newWritesUninstallCmd())
	cmd.AddCommand(newWritesSnapshotCmd())
	cmd.AddCommand(newWritesRecordCmd())
	cmd.AddCommand(newWritesCheckCmd())
	cmd.AddCommand(newWritesReviewCmd())
	return cmd
}

func openWritesPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	if strings.TrimSpace(dsn) == "" {
		dsn = os.Getenv("SAGAD_POSTGRES_DSN")
	}
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("missing --dsn (or SAGAD_POSTGRES_DSN)")
	}
	return pgxpool.New(ctx, dsn)
}

func splitCSV(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func newWritesInstallCmd() *cobra.Command {
	var dsn, schemasRaw string
	var disposable bool
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install sagad_writes trigger journal on a disposable PostgreSQL database",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !disposable {
				return errors.New("refusing to install triggers without --disposable")
			}
			pool, err := openWritesPool(cmd.Context(), dsn)
			if err != nil {
				return err
			}
			defer pool.Close()
			hash, err := writes.Install(cmd.Context(), pool, writes.InstallOptions{
				Disposable: disposable,
				Schemas:    splitCSV(schemasRaw),
			})
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Installed %s trigger journal (catalog=%s)\n", writes.JournalSchema, hash[:12])
			return nil
		},
	}
	cmd.Flags().StringVar(&dsn, "dsn", "", "PostgreSQL DSN (defaults to SAGAD_POSTGRES_DSN)")
	cmd.Flags().BoolVar(&disposable, "disposable", false, "Confirm this database is disposable and safe for trigger installation")
	cmd.Flags().StringVar(&schemasRaw, "schemas", "", "Optional comma-separated schemas to watch")
	return cmd
}

func newWritesUninstallCmd() *cobra.Command {
	var dsn, schemasRaw string
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove sagad_writes triggers and journal schema",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pool, err := openWritesPool(cmd.Context(), dsn)
			if err != nil {
				return err
			}
			defer pool.Close()
			if err := writes.Uninstall(cmd.Context(), pool, splitCSV(schemasRaw)); err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Uninstalled sagad_writes trigger journal")
			return nil
		},
	}
	cmd.Flags().StringVar(&dsn, "dsn", "", "PostgreSQL DSN (defaults to SAGAD_POSTGRES_DSN)")
	cmd.Flags().StringVar(&schemasRaw, "schemas", "", "Optional comma-separated schemas")
	return cmd
}

func newWritesSnapshotCmd() *cobra.Command {
	var dsn, tablesRaw string
	cmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Capture a keyed-digest snapshot of listed PostgreSQL tables via pgsnapshot",
		RunE: func(cmd *cobra.Command, _ []string) error {
			tables := splitCSV(tablesRaw)
			if len(tables) == 0 {
				return errors.New("specify at least one table via --tables t1,t2")
			}
			pool, err := openWritesPool(cmd.Context(), dsn)
			if err != nil {
				return err
			}
			defer pool.Close()
			snap, err := pgsnapshot.New(pool, tables...)
			if err != nil {
				return err
			}
			if _, err := snap.Capture(cmd.Context()); err != nil {
				return err
			}
			out, _ := json.MarshalIndent(map[string]any{
				"tables": tables,
				"status": "captured",
			}, "", "  ")
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(out))
			return nil
		},
	}
	cmd.Flags().StringVar(&dsn, "dsn", "", "PostgreSQL DSN (defaults to SAGAD_POSTGRES_DSN)")
	cmd.Flags().StringVar(&tablesRaw, "tables", "", "Comma-separated table names to snapshot")
	return cmd
}

func newWritesRecordCmd() *cobra.Command {
	var dsn, outPath, schemasRaw, ignoreColsRaw, maskColsRaw string
	var disposable bool
	cmd := &cobra.Command{
		Use:   "record <name> -- <command...>",
		Short: "Run a scenario and save its normalized PostgreSQL writes as a baseline file",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			subArgs := args[1:]
			if outPath == "" {
				outPath = filepath.Join("baselines", name+".json")
			}
			pool, err := openWritesPool(cmd.Context(), dsn)
			if err != nil {
				return err
			}
			defer pool.Close()
			schemas := splitCSV(schemasRaw)
			if disposable {
				if _, err := writes.Install(cmd.Context(), pool, writes.InstallOptions{Disposable: true, Schemas: schemas}); err != nil {
					return err
				}
			}
			if err := writes.ClearJournal(cmd.Context(), pool); err != nil {
				return err
			}
			if err := runWritesSubcmd(cmd.Context(), subArgs, "record", "sagad-record-1"); err != nil {
				return fmt.Errorf("record command failed: %w", err)
			}
			rows, catChanged, catHash, err := writes.ReadJournal(cmd.Context(), pool, schemas)
			if err != nil {
				return err
			}
			if catChanged {
				return errors.New("UNVERIFIED: database table catalog changed during record run")
			}
			if len(rows) == 0 {
				return errors.New("UNVERIFIED: no writes were captured in sagad_writes.journal")
			}
			nopts := writes.NormalizeOptions{
				IgnoreCols: splitCSV(ignoreColsRaw),
				MaskCols:   splitCSV(maskColsRaw),
			}
			norm := writes.Normalize(rows, nopts)
			base := writes.BuildBaseline(name, catHash, norm, nopts)
			if err := writes.SaveBaseline(outPath, base); err != nil {
				return err
			}
			tables := make(map[string]bool)
			for _, w := range norm {
				tables[w.Table] = true
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Baseline saved: %d writes in %d tables (%s)\n", len(norm), len(tables), outPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&dsn, "dsn", "", "PostgreSQL DSN (defaults to SAGAD_POSTGRES_DSN)")
	cmd.Flags().BoolVar(&disposable, "disposable", false, "Install trigger journal before recording")
	cmd.Flags().StringVar(&outPath, "out", "", "Baseline JSON output path (defaults to baselines/<name>.json)")
	cmd.Flags().StringVar(&schemasRaw, "schemas", "", "Optional comma-separated schemas to watch")
	cmd.Flags().StringVar(&ignoreColsRaw, "ignore-cols", "", "Comma-separated column names to ignore in addition to timestamps")
	cmd.Flags().StringVar(&maskColsRaw, "mask-cols", "", "Comma-separated column names to mask with [MASKED]")
	return cmd
}

func newWritesCheckCmd() *cobra.Command {
	var dsn, baselinePath, schemasRaw, ignoreColsRaw, maskColsRaw, fault, format string
	var ciMode bool
	cmd := &cobra.Command{
		Use:   "check <name> -- <command...>",
		Short: "Compare PostgreSQL writes against an approved baseline (optionally with --fault lost-response)",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			subArgs := args[1:]
			if baselinePath == "" {
				baselinePath = filepath.Join("baselines", name+".json")
			}
			base, err := writes.LoadBaseline(baselinePath)
			if err != nil {
				return err
			}
			pool, err := openWritesPool(cmd.Context(), dsn)
			if err != nil {
				return err
			}
			defer pool.Close()
			schemas := splitCSV(schemasRaw)
			if err := writes.ClearJournal(cmd.Context(), pool); err != nil {
				return err
			}
			callKey := "sagad-check-" + name
			if err := runWritesSubcmd(cmd.Context(), subArgs, "check", callKey); err != nil {
				return fmt.Errorf("check command failed: %w", err)
			}
			switch fault {
			case "":
				// normal baseline check
			case "duplicate-delivery":
				// Re-deliver the same payload/idempotency key twice.
				if err := runWritesSubcmd(cmd.Context(), subArgs, "duplicate-delivery", callKey); err != nil {
					return fmt.Errorf("duplicate-delivery call failed: %w", err)
				}
			case "lost-response":
				// First call committed; simulate lost response by invoking retry.
				// If the retry exits non-zero without completing, report explicit NO_RETRY (never PASS).
				if err := runWritesSubcmd(cmd.Context(), subArgs, "lost-response-retry", callKey); err != nil {
					res := writes.CheckResult{
						Name:    name,
						Verdict: writes.VerdictNoRetry,
						Fault:   fault,
						NoRetry: true,
						Reason:  fmt.Sprintf("retry command failed without completing after lost response: %v", err),
					}
					switch strings.ToLower(strings.TrimSpace(format)) {
					case "json":
						jb, _ := res.FormatJSON()
						_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(jb))
					case "markdown", "md":
						_, _ = fmt.Fprint(cmd.OutOrStdout(), res.FormatMarkdown())
					default:
						_, _ = fmt.Fprint(cmd.OutOrStdout(), res.FormatText())
					}
					return &exitCodeError{code: 2, err: fmt.Errorf("write diff NO_RETRY: %s", res.Reason)}
				}
			default:
				return fmt.Errorf("unsupported --fault %q (supported: lost-response, duplicate-delivery)", fault)
			}
			rows, catChanged, catHash, err := writes.ReadJournal(cmd.Context(), pool, schemas)
			if err != nil {
				return err
			}
			nopts := writes.NormalizeOptions{
				IgnoreCols: append(base.IgnoreCols, splitCSV(ignoreColsRaw)...),
				MaskCols:   append(base.MaskCols, splitCSV(maskColsRaw)...),
			}
			seen := writes.Normalize(rows, nopts)
			res := writes.Compare(base, seen, catChanged, fault)
			if res.Verdict == writes.VerdictChanged && !writes.IsCI(ciMode) {
				cand := writes.BuildBaseline(name, catHash, seen, nopts)
				if pendingPath, pErr := writes.SavePendingBaseline(baselinePath, cand); pErr == nil {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Pending baseline written to %s (run `sagactl writes review` to accept)\n", pendingPath)
				}
			}
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "json":
				jb, _ := res.FormatJSON()
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(jb))
			case "markdown", "md":
				_, _ = fmt.Fprint(cmd.OutOrStdout(), res.FormatMarkdown())
			default:
				_, _ = fmt.Fprint(cmd.OutOrStdout(), res.FormatText())
			}
			if ec := res.ExitCode(); ec != 0 {
				return &exitCodeError{code: ec, err: fmt.Errorf("write diff %s: %s", res.Verdict, res.Reason)}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dsn, "dsn", "", "PostgreSQL DSN (defaults to SAGAD_POSTGRES_DSN)")
	cmd.Flags().StringVar(&baselinePath, "baseline", "", "Baseline JSON path (defaults to baselines/<name>.json)")
	cmd.Flags().StringVar(&schemasRaw, "schemas", "", "Optional comma-separated schemas to watch")
	cmd.Flags().StringVar(&ignoreColsRaw, "ignore-cols", "", "Extra comma-separated columns to ignore")
	cmd.Flags().StringVar(&maskColsRaw, "mask-cols", "", "Extra comma-separated columns to mask")
	cmd.Flags().StringVar(&fault, "fault", "", "Optional fault to inject: lost-response or duplicate-delivery")
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text, json, or markdown")
	cmd.Flags().BoolVar(&ciMode, "ci", false, "Strict read-only CI mode (never write *.new.json pending baselines)")
	return cmd
}

func runWritesSubcmd(ctx context.Context, subArgs []string, phase, callKey string) error {
	if len(subArgs) == 0 {
		return errors.New("missing command after --")
	}
	//nolint:gosec // user-provided test command executed directly without shell interpolation
	c := exec.CommandContext(ctx, subArgs[0], subArgs[1:]...)
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	c.Env = append(os.Environ(), "SAGAD_PHASE="+phase, "SAGAD_CALL_KEY="+callKey)
	return c.Run()
}
