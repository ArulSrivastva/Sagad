package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// verifyWatchArgs rebuilds the verify flags for a fresh command instance,
// dropping --watch-files itself so each re-run is a single verification with
// clean flag state. Changed flags only; defaults stay defaults.
func verifyWatchArgs(cmd *cobra.Command) []string {
	var args []string
	cmd.Flags().Visit(func(flag *pflag.Flag) {
		if flag.Name == "watch-files" {
			return
		}
		if flag.Value.Type() == "stringArray" {
			values, err := cmd.Flags().GetStringArray(flag.Name)
			if err != nil {
				return
			}
			for _, value := range values {
				args = append(args, "--"+flag.Name+"="+value)
			}
			return
		}
		args = append(args, "--"+flag.Name+"="+flag.Value.String())
	})
	return args
}

// runVerifyWatch is the --watch-files entry point: SIGINT/SIGTERM cancel the
// context, and each (re-)run executes a fresh verify command with the same
// flags so no state leaks between runs.
func runVerifyWatch(cmd *cobra.Command, pattern string) error {
	if _, err := snapshotWatchFiles(pattern); err != nil {
		return err
	}
	parent := cmd.Context()
	if parent == nil {
		parent = context.Background()
	}
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	args := verifyWatchArgs(cmd)
	stdout, stderr := cmd.OutOrStdout(), cmd.ErrOrStderr()
	logf := func(format string, a ...any) {
		_, _ = fmt.Fprintf(stderr, format+"\n", a...)
	}
	return runWatchLoop(ctx, pattern, defaultWatchPollInterval, defaultWatchDebounce, func(runCtx context.Context) error {
		fresh := newVerifyCmd()
		fresh.SetOut(stdout)
		fresh.SetErr(stderr)
		fresh.SetArgs(args)
		return fresh.ExecuteContext(runCtx)
	}, logf)
}
