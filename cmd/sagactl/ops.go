package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/sim"
	"github.com/ArulSrivastva/Sagad/packages/core/watch"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// exitCodeError carries a non-default process exit code without calling os.Exit inside Cobra handlers.
type exitCodeError struct {
	code int
	err  error
}

func (e *exitCodeError) Error() string { return e.err.Error() }
func (e *exitCodeError) Unwrap() error { return e.err }

type adminConnFlags struct {
	addr      string
	tokenEnv  string
	tokenFile string
	caCert    string
	timeout   time.Duration
	asJSON    bool
}

func (f *adminConnFlags) bind(cmd *cobra.Command) {
	defaultAddr := os.Getenv("SAGAD_ADMIN_ADDR")
	if defaultAddr == "" {
		defaultAddr = "127.0.0.1:9090"
	}
	cmd.PersistentFlags().StringVar(&f.addr, "admin-addr", defaultAddr, "Admin gRPC address (host:port or unix:///path)")
	cmd.PersistentFlags().StringVar(&f.tokenEnv, "operator-token-env", "SAGAD_OPERATOR_TOKEN", "Env var containing operator bearer token")
	cmd.PersistentFlags().StringVar(&f.tokenFile, "operator-token-file", "", "File containing operator bearer token")
	cmd.PersistentFlags().StringVar(&f.caCert, "ca-cert", os.Getenv("SAGAD_CA_CERT"), "Optional PEM CA certificate for Admin gRPC TLS verification")
	cmd.PersistentFlags().DurationVar(&f.timeout, "timeout", 15*time.Second, "RPC timeout duration")
	cmd.PersistentFlags().BoolVar(&f.asJSON, "json", false, "Emit machine-readable JSON output")
}

func (f *adminConnFlags) resolveToken() (string, error) {
	if f.tokenFile != "" {
		clean := filepath.Clean(f.tokenFile)
		root, err := os.OpenRoot(filepath.Dir(clean))
		if err != nil {
			return "", fmt.Errorf("open operator token dir: %w", err)
		}
		defer func() { _ = root.Close() }()
		data, err := root.ReadFile(filepath.Base(clean))
		if err != nil {
			return "", fmt.Errorf("read operator token file: %w", err)
		}
		tok := strings.TrimSpace(string(data))
		if tok == "" {
			return "", errors.New("operator token file is empty")
		}
		return tok, nil
	}
	if f.tokenEnv != "" {
		if tok := strings.TrimSpace(os.Getenv(f.tokenEnv)); tok != "" {
			return tok, nil
		}
	}
	return "", fmt.Errorf("operator token required: set %s or pass --operator-token-file", f.tokenEnv)
}

func (f *adminConnFlags) dial(parent context.Context) (context.Context, context.CancelFunc, *grpc.ClientConn, *gateway.AdminClient, error) {
	tok, err := f.resolveToken()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	target := f.addr
	if strings.HasPrefix(target, "unix://") {
		target = "unix:" + strings.TrimPrefix(target, "unix://")
	}
	creds := insecure.NewCredentials()
	if f.caCert != "" {
		clean := filepath.Clean(f.caCert)
		root, rootErr := os.OpenRoot(filepath.Dir(clean))
		if rootErr != nil {
			return nil, nil, nil, nil, fmt.Errorf("open ca-cert dir: %w", rootErr)
		}
		pemBytes, readErr := root.ReadFile(filepath.Base(clean))
		_ = root.Close()
		if readErr != nil {
			return nil, nil, nil, nil, fmt.Errorf("read ca-cert: %w", readErr)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, nil, nil, nil, fmt.Errorf("invalid PEM CA certificate %s", f.caCert)
		}
		creds = credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		})
	}
	cc, err := grpc.NewClient(target, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("dial admin %s: %w", f.addr, err)
	}
	baseCtx := parent
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	timeout := f.timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(baseCtx, timeout)
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+tok))
	return ctx, cancel, cc, gateway.NewAdminClient(cc), nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func newRunsCmd() *cobra.Command {
	var flags adminConnFlags
	var limit int32
	runsCmd := &cobra.Command{
		Use:   "runs",
		Short: "Inspect saga runs via sagad Admin API",
	}
	flags.bind(runsCmd)

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List recent saga runs",
		RunE: func(cmd *cobra.Command, _ []string) error {
			asJSON, err := listJSON(cmd, flags.asJSON)
			if err != nil {
				return err
			}
			ctx, cancel, cc, client, err := flags.dial(cmd.Context())
			if err != nil {
				return err
			}
			defer cancel()
			defer func() { _ = cc.Close() }()

			if limit < 1 {
				limit = 1
			}
			if limit > 1000 {
				limit = 1000
			}
			resp, err := client.ListRuns(ctx, &gateway.ListRunsRequest{Limit: limit})
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), resp)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-20s %-8s %-22s %-10s\n", "RUN ID", "MODE", "STATUS", "POLICY")
			for _, r := range resp.Runs {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-20s %-8s %-22s %-10s\n", r.RunID, r.Mode, r.Status, r.PolicyVersion)
			}
			return nil
		},
	}
	listCmd.Flags().String("format", "table", "Output format (table or json)")
	listCmd.Flags().Int32Var(&limit, "limit", 20, "Maximum number of runs to return")
	runsCmd.AddCommand(listCmd)
	return runsCmd
}

func newDiffCmd() *cobra.Command {
	var flags adminConnFlags
	var failOnRegression bool
	cmd := &cobra.Command{
		Use:   "diff <run_id | old.yaml new.yaml>",
		Short: "Render a run diff (1 arg) or breaking safety diff between two OCS manifests (2 args)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 2 {
				oldM, err := ocs.ParseManifestFile(args[0])
				if err != nil {
					return err
				}
				newM, err := ocs.ParseManifestFile(args[1])
				if err != nil {
					return err
				}
				diff := ocs.DiffManifests(oldM, newM)
				if flags.asJSON {
					if err := writeJSON(cmd.OutOrStdout(), diff); err != nil {
						return err
					}
				} else {
					_, _ = fmt.Fprint(cmd.OutOrStdout(), diff.FormatText())
				}
				if failOnRegression && diff.HasRegressions {
					return &exitCodeError{
						code: 2,
						err:  fmt.Errorf("manifest diff detected %d safety regression(s)", len(diff.Regressions)),
					}
				}
				return nil
			}

			ctx, cancel, cc, client, err := flags.dial(cmd.Context())
			if err != nil {
				return err
			}
			defer cancel()
			defer func() { _ = cc.Close() }()

			resp, err := client.GetRunDiff(ctx, &gateway.GetRunDiffRequest{RunID: args[0]})
			if err != nil {
				return err
			}
			if flags.asJSON {
				return writeJSON(cmd.OutOrStdout(), resp)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Run: %s (status=%s)\n", resp.RunID, resp.Status)
			for _, s := range resp.Steps {
				symbol := "~"
				switch s.State {
				case "AWAITING_GATE":
					symbol = "!"
				case "DENIED", "REJECTED", "COMPENSATION_FAILED_DLQ":
					symbol = "x"
				case "OUTBOX_HELD":
					symbol = "?"
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s [step %02d] %-32s %-16s %s\n", symbol, s.StepSeq, s.ToolName, s.State, s.Reversibility)
				if s.PreSnapshotJSON != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      pre:  %s\n", s.PreSnapshotJSON)
				}
				if s.InputJSON != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      in:   %s\n", s.InputJSON)
				}
				if s.OutputJSON != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      out:  %s\n", s.OutputJSON)
				}
			}
			return nil
		},
	}
	flags.bind(cmd)
	cmd.Flags().BoolVar(&failOnRegression, "fail-on-regression", false, "Exit with code 2 when manifest diff detects safety regressions")
	return cmd
}

func newApproveCmd() *cobra.Command {
	var flags adminConnFlags
	var operatorID, reason string
	cmd := &cobra.Command{
		Use:   "approve <run_id> <step_seq>",
		Short: "Approve a step paused in AWAITING_GATE",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			stepSeq, err := parseStepSeq(args[1])
			if err != nil {
				return err
			}
			ctx, cancel, cc, client, err := flags.dial(cmd.Context())
			if err != nil {
				return err
			}
			defer cancel()
			defer func() { _ = cc.Close() }()

			resp, err := client.ApproveStep(ctx, &gateway.StepDecisionRequest{
				RunID:      args[0],
				StepSeq:    stepSeq,
				OperatorID: operatorID,
				Reason:     reason,
			})
			if err != nil {
				return err
			}
			if flags.asJSON {
				return writeJSON(cmd.OutOrStdout(), resp)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "APPROVED %s step %d (%s)\n", args[0], stepSeq, resp.Message)
			return nil
		},
	}
	flags.bind(cmd)
	cmd.Flags().StringVar(&operatorID, "operator", "cli-operator", "Operator identity recorded in audit trail")
	cmd.Flags().StringVar(&reason, "reason", "", "Approval justification")
	return cmd
}

func newRejectCmd() *cobra.Command {
	var flags adminConnFlags
	var operatorID, reason string
	cmd := &cobra.Command{
		Use:   "reject <run_id> <step_seq>",
		Short: "Reject a step paused in AWAITING_GATE (triggers auto_rollback if configured)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			stepSeq, err := parseStepSeq(args[1])
			if err != nil {
				return err
			}
			ctx, cancel, cc, client, err := flags.dial(cmd.Context())
			if err != nil {
				return err
			}
			defer cancel()
			defer func() { _ = cc.Close() }()

			resp, err := client.RejectStep(ctx, &gateway.StepDecisionRequest{
				RunID:      args[0],
				StepSeq:    stepSeq,
				OperatorID: operatorID,
				Reason:     reason,
			})
			if err != nil {
				return err
			}
			if flags.asJSON {
				return writeJSON(cmd.OutOrStdout(), resp)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "REJECTED %s step %d (%s)\n", args[0], stepSeq, resp.Message)
			return nil
		},
	}
	flags.bind(cmd)
	cmd.Flags().StringVar(&operatorID, "operator", "cli-operator", "Operator identity recorded in audit trail")
	cmd.Flags().StringVar(&reason, "reason", "", "Rejection justification")
	return cmd
}

func newRollbackCmd() *cobra.Command {
	var flags adminConnFlags
	var operatorID, reason string
	cmd := &cobra.Command{
		Use:   "rollback <run_id>",
		Short: "Unwind a run in reverse step order (exit 0=COMPENSATED, 2=PARTIALLY_COMPENSATED)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel, cc, client, err := flags.dial(cmd.Context())
			if err != nil {
				return err
			}
			defer cancel()
			defer func() { _ = cc.Close() }()

			resp, err := client.RollbackRun(ctx, &gateway.RollbackRunRequest{
				RunID:      args[0],
				OperatorID: operatorID,
				Reason:     reason,
			})
			if err != nil {
				return err
			}
			if flags.asJSON {
				if err := writeJSON(cmd.OutOrStdout(), resp); err != nil {
					return err
				}
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Run %s status: %s (dlq_count=%d)\n", resp.RunID, resp.Status, resp.DlqCount)
				for _, w := range resp.Warnings {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "WARN: %s\n", w)
				}
				if resp.Leftovers != nil && !resp.Leftovers.IsEmpty() {
					_, _ = fmt.Fprint(cmd.OutOrStdout(), resp.Leftovers.FormatText())
				}
			}
			if resp.Status != "COMPENSATED" || resp.DlqCount > 0 {
				return &exitCodeError{
					code: 2,
					err:  fmt.Errorf("run %s finished in status %s (dlq_count=%d)", resp.RunID, resp.Status, resp.DlqCount),
				}
			}
			return nil
		},
	}
	flags.bind(cmd)
	cmd.Flags().StringVar(&operatorID, "operator", "cli-operator", "Operator identity recorded in audit trail")
	cmd.Flags().StringVar(&reason, "reason", "operator rollback", "Rollback justification")
	return cmd
}

func newDLQCmd() *cobra.Command {
	var flags adminConnFlags
	dlqCmd := &cobra.Command{
		Use:   "dlq",
		Short: "Inspect, retry, and resolve dead-letter rollback entries",
	}
	flags.bind(dlqCmd)

	var showAll bool
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List dead-letter entries (unresolved by default)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			asJSON, err := listJSON(cmd, flags.asJSON)
			if err != nil {
				return err
			}
			ctx, cancel, cc, client, err := flags.dial(cmd.Context())
			if err != nil {
				return err
			}
			defer cancel()
			defer func() { _ = cc.Close() }()

			resp, err := client.ListDLQ(ctx, &gateway.ListDLQRequest{UnresolvedOnly: !showAll})
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), resp)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-24s %-16s %-5s %-18s %s\n", "DLQ ID", "RUN ID", "SEQ", "REASON", "ERROR")
			for _, e := range resp.Entries {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-24s %-16s %-5d %-18s %s\n", e.ID, e.RunID, e.StepSeq, e.Reason, e.ErrorDetail)
			}
			return nil
		},
	}
	listCmd.Flags().String("format", "table", "Output format (table or json)")
	listCmd.Flags().BoolVar(&showAll, "all", false, "Include resolved DLQ entries")

	inspectCmd := &cobra.Command{
		Use:   "inspect <dlq_id>",
		Short: "Print details for a single DLQ entry",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel, cc, client, err := flags.dial(cmd.Context())
			if err != nil {
				return err
			}
			defer cancel()
			defer func() { _ = cc.Close() }()

			resp, err := client.ListDLQ(ctx, &gateway.ListDLQRequest{UnresolvedOnly: false})
			if err != nil {
				return err
			}
			for _, e := range resp.Entries {
				if e.ID != args[0] {
					continue
				}
				if flags.asJSON {
					return writeJSON(cmd.OutOrStdout(), e)
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "DLQ ID:  %s\nRun ID:  %s\nStep:    %d\nReason:  %s\nError:   %s\n",
					e.ID, e.RunID, e.StepSeq, e.Reason, e.ErrorDetail)
				return nil
			}
			return fmt.Errorf("dlq entry %q not found", args[0])
		},
	}

	var ignoreDrift bool
	var operatorID string
	retryCmd := &cobra.Command{
		Use:   "retry <dlq_id>",
		Short: "Request retry for a DLQ compensation entry",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel, cc, client, err := flags.dial(cmd.Context())
			if err != nil {
				return err
			}
			defer cancel()
			defer func() { _ = cc.Close() }()

			resp, err := client.RetryDLQStep(ctx, &gateway.RetryDLQStepRequest{
				DLQID:       args[0],
				IgnoreDrift: ignoreDrift,
				OperatorID:  operatorID,
			})
			if err != nil {
				return err
			}
			if flags.asJSON {
				return writeJSON(cmd.OutOrStdout(), resp)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "RETRY %s state=%s\n", args[0], resp.State)
			return nil
		},
	}
	retryCmd.Flags().BoolVar(&ignoreDrift, "ignore-drift", false, "Override strict_cas drift protection")
	retryCmd.Flags().StringVar(&operatorID, "operator", "cli-operator", "Operator identity")

	var note, resolveOperator string
	resolveCmd := &cobra.Command{
		Use:   "resolve <dlq_id>",
		Short: "Mark a DLQ entry manually resolved with an audit note",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(note) == "" {
				return errors.New("non-empty --note is required")
			}
			ctx, cancel, cc, client, err := flags.dial(cmd.Context())
			if err != nil {
				return err
			}
			defer cancel()
			defer func() { _ = cc.Close() }()

			resp, err := client.ResolveDLQEntry(ctx, &gateway.ResolveDLQEntryRequest{
				DLQID:      args[0],
				Note:       note,
				OperatorID: resolveOperator,
			})
			if err != nil {
				return err
			}
			if flags.asJSON {
				return writeJSON(cmd.OutOrStdout(), resp)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "RESOLVED %s (%s)\n", args[0], note)
			return nil
		},
	}
	resolveCmd.Flags().StringVar(&note, "note", "", "Manual reconciliation note (required)")
	resolveCmd.Flags().StringVar(&resolveOperator, "operator", "cli-operator", "Operator identity")
	_ = resolveCmd.MarkFlagRequired("note")

	dlqCmd.AddCommand(listCmd, inspectCmd, retryCmd, resolveCmd)
	return dlqCmd
}

func newWatchCmd() *cobra.Command {
	var flags adminConnFlags
	var interval time.Duration
	cmd := &cobra.Command{
		Use:   "watch <run_id>",
		Short: "Stream run step transitions, or run/report Watch-Only Shadow Mode",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}
			if interval <= 0 {
				interval = 500 * time.Millisecond
			}
			seen := make(map[int32]string)
			ticker := time.NewTicker(interval)
			defer ticker.Stop()

			poll := func() (bool, error) {
				ctx, cancel, cc, client, err := flags.dial(cmd.Context())
				if err != nil {
					return false, err
				}
				defer cancel()
				defer func() { _ = cc.Close() }()

				resp, err := client.GetRunDiff(ctx, &gateway.GetRunDiffRequest{RunID: args[0]})
				if err != nil {
					return false, err
				}
				for _, s := range resp.Steps {
					if prev, ok := seen[s.StepSeq]; !ok || prev != s.State {
						seen[s.StepSeq] = s.State
						_, _ = fmt.Fprintf(cmd.OutOrStdout(), "[step %02d] %-32s -> %s\n", s.StepSeq, s.ToolName, s.State)
					}
				}
				return isTerminalRunStatus(resp.Status), nil
			}

			done, err := poll()
			if err != nil || done {
				return err
			}
			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			for {
				select {
				case <-baseCtx.Done():
					return nil
				case <-ticker.C:
					done, err := poll()
					if err != nil || done {
						return err
					}
				}
			}
		},
	}
	flags.bind(cmd)
	cmd.Flags().DurationVar(&interval, "interval", 500*time.Millisecond, "Polling interval")

	var (
		proxyListen    string
		proxyUpstream  string
		proxyDB        string
		proxyManifests string
	)
	proxyCmd := &cobra.Command{
		Use:   "proxy",
		Short: "Start non-blocking Watch-Only Shadow Mode HTTP/MCP proxy",
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := watch.OpenStore(cmd.Context(), proxyDB)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			manifests := map[string]*ocs.Manifest{}
			if proxyManifests != "" {
				loaded, loadErr := sim.LoadManifestDir(proxyManifests)
				if loadErr != nil {
					return loadErr
				}
				manifests = loaded
			}
			p, err := watch.NewProxy(proxyUpstream, store, manifests)
			if err != nil {
				return err
			}
			defer func() {
				flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = p.Close(flushCtx)
			}()

			srv := &http.Server{
				Addr:              proxyListen,
				Handler:           p,
				ReadHeaderTimeout: 10 * time.Second,
			}
			errCh := make(chan error, 1)
			go func() {
				if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					errCh <- err
				}
			}()
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Sagad watch-only shadow proxy listening on %s -> %s (db=%s)\n", proxyListen, proxyUpstream, proxyDB)
			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			select {
			case err := <-errCh:
				return err
			case <-baseCtx.Done():
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				return srv.Shutdown(shutdownCtx)
			}
		},
	}
	proxyCmd.Flags().StringVar(&proxyListen, "listen", "127.0.0.1:8080", "Listen address for watch proxy")
	proxyCmd.Flags().StringVar(&proxyUpstream, "upstream", "", "Upstream HTTP/MCP URL to observe transparently (required)")
	proxyCmd.Flags().StringVar(&proxyDB, "db", "sagad-watch.db", "SQLite WAL telemetry database path")
	proxyCmd.Flags().StringVar(&proxyManifests, "manifests", "", "Optional directory of OCS manifests for verified-undo classification")
	_ = proxyCmd.MarkFlagRequired("upstream")

	var (
		repDB     string
		repSince  string
		repFormat string
	)
	reportCmd := &cobra.Command{
		Use:   "report",
		Short: "Summarize Watch-Only Shadow Mode write coverage from SQLite telemetry",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runWatchReport(cmd.Context(), cmd.OutOrStdout(), repDB, repSince, repFormat)
		},
	}
	reportCmd.Flags().StringVar(&repDB, "db", "sagad-watch.db", "SQLite WAL telemetry database path")
	reportCmd.Flags().StringVar(&repSince, "since", "7d", "Lookback window (e.g., 24h, 7d, 30d, all)")
	reportCmd.Flags().StringVar(&repFormat, "format", "text", "Output format: text, json, markdown")

	var (
		expDB     string
		expSince  string
		expFormat string
		expOut    string
	)

	exportCmd := &cobra.Command{
		Use:   "export",
		Short: "Export observed write events without verified undo coverage",
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()

			if expOut != "" {
				file, err := os.Create(filepath.Clean(expOut)) //nolint:gosec // G304: user-provided CLI --out path.
				if err != nil {
					return fmt.Errorf("create export file: %w", err)
				}
				defer func() { _ = file.Close() }()
				out = file
			}

			return runWatchExport(
				cmd.Context(),
				out,
				expDB,
				expSince,
				expFormat,
			)
		},
	}

	exportCmd.Flags().StringVar(&expDB, "db", "sagad-watch.db", "SQLite WAL telemetry database path")
	exportCmd.Flags().StringVar(&expSince, "since", "7d", "Lookback window (e.g., 24h, 7d, 30d, all)")
	exportCmd.Flags().StringVar(&expFormat, "format", "json", "Export format: json or csv")
	exportCmd.Flags().StringVar(&expOut, "out", "", "Output file path (default: stdout)")

	cmd.AddCommand(proxyCmd, reportCmd, exportCmd)
	return cmd
}

func runWatchReport(ctx context.Context, out io.Writer, dbPath, sinceStr, format string) error {
	since, err := parseLookbackDuration(sinceStr)
	if err != nil {
		return err
	}
	store, err := watch.OpenStore(ctx, dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	sum, err := store.Summarize(ctx, since)
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		b, err := sum.FormatJSON()
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(out, string(b))
	case "markdown", "md":
		_, _ = fmt.Fprint(out, sum.FormatMarkdown())
	default:
		_, _ = fmt.Fprint(out, sum.FormatText())
	}
	return nil
}

func runWatchExport(ctx context.Context, out io.Writer, dbPath, sinceStr, format string) error {
	since, err := parseLookbackDuration(sinceStr)
	if err != nil {
		return err
	}

	store, err := watch.OpenStore(ctx, dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	events, err := store.ExportEvents(ctx, since)
	if err != nil {
		return err
	}

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		return watch.WriteEventsJSON(out, events)
	case "csv":
		return watch.WriteEventsCSV(out, events)
	default:
		return fmt.Errorf("unsupported export format %q: expected json or csv", format)
	}
}

func parseLookbackDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" || s == "all" || s == "0" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || days < 0 {
			return 0, fmt.Errorf("invalid --since duration %q", raw)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid --since duration %q", raw)
	}
	return d, nil
}

func isTerminalRunStatus(status string) bool {
	switch status {
	case "COMPLETED", "COMPENSATED", "PARTIALLY_COMPENSATED", "ABORTED", "FAILED":
		return true
	default:
		return false
	}
}

func parseStepSeq(raw string) (int32, error) {
	n, err := strconv.ParseInt(raw, 10, 32)
	if err != nil || n < 1 || n > 1_000_000 {
		return 0, fmt.Errorf("invalid step_seq %q: expected positive integer", raw)
	}
	return int32(n), nil
}

func listJSON(cmd *cobra.Command, legacy bool) (bool, error) {
	format, err := cmd.Flags().GetString("format")
	if err != nil {
		return false, err
	}
	switch format {
	case "json":
		return true, nil
	case "table":
		return legacy && !cmd.Flags().Changed("format"), nil
	default:
		return false, fmt.Errorf("invalid --format %q: expected table or json", format)
	}
}
