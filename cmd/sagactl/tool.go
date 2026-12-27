package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
	"github.com/ArulSrivastva/Sagad/packages/core/verify"
	"github.com/spf13/cobra"
)

func newToolCmd() *cobra.Command {
	toolCmd := &cobra.Command{
		Use:   "tool",
		Short: "Inspect and manage tool undo circuit breakers",
	}
	toolCmd.AddCommand(newToolStatusCmd(), newToolResetCmd())
	return toolCmd
}

func openToolLedger(ctx context.Context, dbDriver, dbDSN string) (ledger.LedgerStore, error) {
	var store ledger.LedgerStore
	var err error
	switch strings.ToLower(strings.TrimSpace(dbDriver)) {
	case "", "sqlite":
		store, err = ledger.NewSQLiteStore(ctx, dbDSN)
	case "postgres":
		store, err = ledger.NewPostgresStore(ctx, dbDSN)
	default:
		return nil, fmt.Errorf("unsupported db-driver %q", dbDriver)
	}
	if err != nil {
		return nil, err
	}
	if err := store.MigrateUp(ctx); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

func newToolStatusCmd() *cobra.Command {
	var (
		dbDriver string
		dbDSN    string
		format   string
	)
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show tool undo circuit breaker states and failure counts",
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := openToolLedger(cmd.Context(), dbDriver, dbDSN)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			var breakers []*ledger.ToolBreaker
			if err := store.WithTx(cmd.Context(), func(tx ledger.Tx) error {
				var txErr error
				breakers, txErr = tx.ListToolBreakers(cmd.Context())
				return txErr
			}); err != nil {
				return err
			}
			for _, b := range breakers {
				b.LastErrorRedacted = redact.Scrub(b.LastErrorRedacted)
			}

			if strings.ToLower(strings.TrimSpace(format)) == "json" {
				return writeJSON(cmd.OutOrStdout(), breakers)
			}
			if len(breakers) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No tool circuit breakers recorded yet.")
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-28s %-24s %-10s %s\n", "TOOL", "STATE", "FAILS", "LAST_ERROR")
			for _, b := range breakers {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-28s %-24s %d/%-8d %s\n",
					b.ToolName, b.State, b.ConsecutiveUndoFailures, b.Threshold, b.LastErrorRedacted)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dbDriver, "db-driver", envOrDefault("SAGAD_DB_DRIVER", "sqlite"), "Ledger driver: sqlite or postgres")
	cmd.Flags().StringVar(&dbDSN, "db", envOrDefault("SAGAD_DB_DSN", "sagad.db"), "SQLite file path or PostgreSQL DSN")
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text or json")
	return cmd
}

func newToolResetCmd() *cobra.Command {
	var (
		dbDriver       string
		dbDSN          string
		reason         string
		verifyManifest string
		inputPath      string
		targetURL      string
		postgresDSN    string
		force          bool
		actor          string
	)
	cmd := &cobra.Command{
		Use:   "reset <tool-name>",
		Short: "Reset a tripped tool circuit breaker after verification or explicit --force",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			toolName := args[0]
			if strings.TrimSpace(reason) == "" {
				return errors.New("--reason is required to audit circuit breaker resets")
			}
			if strings.TrimSpace(verifyManifest) == "" && !force {
				return errors.New("specify either --verify-manifest <path> or explicit --force")
			}

			if verifyManifest != "" {
				inputMap := map[string]any{}
				if inputPath != "" {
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
				rep, vErr := verify.Run(cmd.Context(), verify.Options{
					Mode:         verify.ModeManifest,
					ManifestPath: verifyManifest,
					Input:        inputMap,
					TargetURL:    targetURL,
					PostgresDSN:  postgresDSN,
				})
				if vErr != nil {
					return vErr
				}
				_, _ = fmt.Fprint(cmd.OutOrStdout(), rep.FormatTable())
				if !rep.AllPassed {
					return &exitCodeError{
						code: 2,
						err:  fmt.Errorf("verification failed for %s: breaker remains OPEN_REQUIRE_APPROVAL", toolName),
					}
				}
			}

			if strings.TrimSpace(actor) == "" {
				if u, uErr := user.Current(); uErr == nil && u.Username != "" {
					actor = u.Username
				} else {
					actor = "cli-operator"
				}
			}

			store, err := openToolLedger(cmd.Context(), dbDriver, dbDSN)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			now := time.Now().UTC()
			if err := store.WithTx(cmd.Context(), func(tx ledger.Tx) error {
				b, gErr := tx.GetToolBreaker(cmd.Context(), toolName)
				if errors.Is(gErr, ledger.ErrNotFound) {
					b = &ledger.ToolBreaker{ToolName: toolName, Threshold: 3}
				} else if gErr != nil {
					return gErr
				}
				b.State = "CLOSED"
				b.ConsecutiveUndoFailures = 0
				b.TrippedAt = nil
				b.LastErrorRedacted = ""
				b.UpdatedAt = now
				if err := tx.UpsertToolBreaker(cmd.Context(), b); err != nil {
					return err
				}
				return tx.RecordToolBreakerReset(cmd.Context(), &ledger.ToolBreakerAudit{
					ID:                 randomHexID(8),
					ToolName:           toolName,
					ResetAt:            now,
					Actor:              redact.Scrub(actor),
					Reason:             redact.Scrub(reason),
					VerifiedByManifest: verifyManifest,
					Forced:             force,
				})
			}); err != nil {
				return err
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "RESET %s -> CLOSED (reason=%s)\n", toolName, redact.Scrub(reason))
			return nil
		},
	}
	cmd.Flags().StringVar(&dbDriver, "db-driver", envOrDefault("SAGAD_DB_DRIVER", "sqlite"), "Ledger driver: sqlite or postgres")
	cmd.Flags().StringVar(&dbDSN, "db", envOrDefault("SAGAD_DB_DSN", "sagad.db"), "SQLite file path or PostgreSQL DSN")
	cmd.Flags().StringVar(&reason, "reason", "", "Required audit justification for resetting the breaker")
	cmd.Flags().StringVar(&verifyManifest, "verify-manifest", "", "OCS manifest verified via sagactl verify before resetting")
	cmd.Flags().StringVar(&inputPath, "input", "", "Optional sample JSON input for --verify-manifest")
	cmd.Flags().StringVar(&targetURL, "target-url", "", "Optional HTTP target override for --verify-manifest")
	cmd.Flags().StringVar(&postgresDSN, "postgres-dsn", "", "Optional PostgreSQL DSN for --verify-manifest")
	cmd.Flags().BoolVar(&force, "force", false, "Force reset without re-running sagactl verify (recorded in audit log)")
	cmd.Flags().StringVar(&actor, "actor", "", "Operator actor recorded in tool_breaker_audit")
	return cmd
}

func envOrDefault(k, dflt string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return dflt
}

func randomHexID(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
