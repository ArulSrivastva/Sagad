package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
	"github.com/ArulSrivastva/Sagad/packages/core/watch"
	"github.com/spf13/cobra"
)

func newPRCommentCmd() *cobra.Command {
	var (
		repo           string
		prNum          int
		tokenEnv       string
		apiURL         string
		reportFile     string
		reportJSON     string
		previousReport string
		leftoversFile  string
		watchDB        string
		changedFiles   string
		manifestsDir   string
		scanUnverified bool
		dryRun         bool
	)
	cmd := &cobra.Command{
		Use:   "pr-comment",
		Short: "Render and create/update a sticky Sagad Verify PR comment on GitHub",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var repMD string
			if reportFile != "" {
				if b, err := readLocalFile(reportFile); err == nil {
					repMD = string(b)
				} else {
					return err
				}
			}
			var loMD string
			if leftoversFile != "" {
				if b, err := readLocalFile(leftoversFile); err == nil {
					loMD = "#### Leftovers Snapshot\n\n```json\n" + strings.TrimSpace(string(b)) + "\n```"
				}
			}
			var watchMD string
			if watchDB != "" {
				if st, err := watch.OpenStore(cmd.Context(), watchDB); err == nil {
					if sum, sErr := st.Summarize(cmd.Context(), 7*24*time.Hour); sErr == nil {
						watchMD = sum.FormatMarkdown()
					}
					_ = st.Close()
				}
			}
			var unverified []string
			if scanUnverified && changedFiles != "" {
				var files []string
				for _, line := range strings.FieldsFunc(changedFiles, func(r rune) bool {
					return r == ',' || r == '\n' || r == '\r'
				}) {
					if t := strings.TrimSpace(line); t != "" {
						files = append(files, t)
					}
				}
				unverified = verify.ScanUnverifiedChangedActions(".", manifestsDir, files)
			}

			trendMD, err := renderTrend(reportJSON, previousReport)
			if err != nil {
				return err
			}

			body := verify.RenderStickyPRComment(verify.PRCommentInput{
				ReportMarkdown:    repMD,
				TrendMarkdown:     trendMD,
				LeftoversMarkdown: loMD,
				WatchMarkdown:     watchMD,
				UnverifiedActions: unverified,
			})
			if dryRun {
				_, _ = fmt.Fprint(cmd.OutOrStdout(), body)
				return nil
			}
			if repo == "" {
				repo = os.Getenv("GITHUB_REPOSITORY")
			}
			tok := os.Getenv(tokenEnv)
			return verify.UpsertGitHubPRComment(cmd.Context(), apiURL, repo, prNum, tok, body)
		},
	}
	cmd.Flags().StringVar(&repo, "repo", "", "GitHub repository owner/name (defaults to $GITHUB_REPOSITORY)")
	cmd.Flags().IntVar(&prNum, "pr", 0, "Pull request number")
	cmd.Flags().StringVar(&tokenEnv, "token-env", "GITHUB_TOKEN", "Env var containing GitHub API token")
	cmd.Flags().StringVar(&apiURL, "api-url", "https://api.github.com", "GitHub REST API base URL")
	cmd.Flags().StringVar(&reportFile, "report-file", "", "Markdown report file from sagactl verify --markdown")
	cmd.Flags().StringVar(&reportJSON, "report-json", "", "JSON report from this run to diff against --previous-report: a single sagactl verify --json report or a suite --suite --json report (multi-run --runs reports are not supported)")
	cmd.Flags().StringVar(&previousReport, "previous-report", "", "Previous run's verify JSON report; renders a newly fixed / newly failing / unchanged trend table")
	cmd.Flags().StringVar(&leftoversFile, "leftovers-file", "", "Optional JSON leftovers report file")
	cmd.Flags().StringVar(&watchDB, "watch-db", "", "Optional SQLite watch telemetry DB to include in comment")
	cmd.Flags().StringVar(&changedFiles, "changed-files", "", "Comma or newline-separated changed PR file paths")
	cmd.Flags().StringVar(&manifestsDir, "manifests", "compensators", "Directory of OCS manifests for --scan-unverified")
	cmd.Flags().BoolVar(&scanUnverified, "scan-unverified", false, "Flag changed mutating handlers or unverified manifests")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print rendered PR comment to stdout without calling GitHub API")
	return cmd
}

// renderTrend diffs this run's verify JSON report against a previous one and
// returns the Markdown delta table. It returns an empty section when no
// previous report is supplied, and a hard error for an unreadable or
// unparseable file rather than an empty table that looks like "no change".
func renderTrend(reportJSON, previousReport string) (string, error) {
	if previousReport == "" {
		if reportJSON != "" {
			return "", fmt.Errorf("--report-json is only used together with --previous-report")
		}
		return "", nil
	}
	if reportJSON == "" {
		return "", fmt.Errorf("--previous-report requires --report-json with this run's verify report")
	}
	currentRaw, err := readLocalFile(reportJSON)
	if err != nil {
		return "", fmt.Errorf("read --report-json: %w", err)
	}
	previousRaw, err := readLocalFile(previousReport)
	if err != nil {
		return "", fmt.Errorf("read --previous-report: %w", err)
	}
	current, err := verify.LoadTrendSnapshot(currentRaw)
	if err != nil {
		return "", fmt.Errorf("current report: %w", err)
	}
	previous, err := verify.LoadTrendSnapshot(previousRaw)
	if err != nil {
		return "", fmt.Errorf("previous report: %w", err)
	}
	return verify.RenderTrendMarkdown(filepath.Base(previousReport), verify.ComputeTrend(previous, current)), nil
}

func readLocalFile(path string) ([]byte, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(filepath.Base(clean))
}
