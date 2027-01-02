package main

import (
	"fmt"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
	"github.com/spf13/cobra"
)

func runVerifyDryRun(cmd *cobra.Command, opts verify.PlanOptions, asJSON, quiet bool) error {
	plan, err := verify.BuildPlan(opts)
	if err != nil {
		return err
	}
	switch {
	case asJSON:
		b, err := plan.FormatJSON()
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
	case quiet:
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), plan.SummaryLine())
	default:
		_, _ = fmt.Fprint(cmd.OutOrStdout(), plan.FormatText())
	}
	return nil
}
