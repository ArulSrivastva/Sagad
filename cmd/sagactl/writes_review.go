package main

import (
	"fmt"

	"github.com/ArulSrivastva/Sagad/packages/core/writes"
	"github.com/spf13/cobra"
)

func newWritesReviewCmd() *cobra.Command {
	var (
		dir          string
		ciMode       bool
		unreferenced bool
		searchDirs   []string
	)
	cmd := &cobra.Command{
		Use:   "review",
		Short: "Interactively accept, reject, or skip pending write-diff baselines",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if unreferenced {
				if len(searchDirs) == 0 {
					searchDirs = []string{"."}
				}
				stale, err := writes.FindUnreferencedBaselines(dir, searchDirs)
				if err != nil {
					return err
				}
				if len(stale) == 0 {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "No unreferenced baselines found in %s\n", dir)
					return nil
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Unreferenced baselines (%d):\n", len(stale))
				for _, p := range stale {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  - %s\n", p)
				}
				return &exitCodeError{code: 2, err: fmt.Errorf("found %d unreferenced baseline file(s)", len(stale))}
			}

			_, err := writes.ReviewInteractive(dir, cmd.InOrStdin(), cmd.OutOrStdout(), ciMode)
			return err
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "baselines", "Directory containing committed and pending (*.new.json) baselines")
	cmd.Flags().BoolVar(&ciMode, "ci", false, "Enforce strict read-only CI mode (fails closed without mutating baselines)")
	cmd.Flags().BoolVar(&unreferenced, "unreferenced", false, "List baseline files not referenced by tests or configs")
	cmd.Flags().StringSliceVar(&searchDirs, "search", nil, "Directories to scan for baseline references (defaults to '.')")
	return cmd
}
