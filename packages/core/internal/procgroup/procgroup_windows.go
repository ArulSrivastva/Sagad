//go:build windows

// Package procgroup provides process-group/tree cleanup shared by the
// verify subprocess runner and the stdio MCP transport, so a timeout or
// context cancellation never orphans child processes.
package procgroup

import (
	"os/exec"
	"strconv"
)

// Configure wires cmd.Cancel to kill the whole process tree. cmd must
// come from exec.CommandContext (Go rejects a non-nil Cancel
// otherwise). Call before cmd.Start.
func Configure(cmd *exec.Cmd) {
	cmd.Cancel = func() error { return KillTree(cmd) }
}

// ConfigureGroup is a no-op on Windows (no process groups); KillTree
// uses taskkill /T. It exists so callers managing the lifecycle
// themselves share one cross-platform call.
func ConfigureGroup(cmd *exec.Cmd) {}

// KillTree force-kills cmd and every descendant via taskkill /T.
func KillTree(cmd *exec.Cmd) error {
	if cmd.Process != nil && cmd.Process.Pid > 0 {
		// Kill the entire child process tree so subshells don't orphan processes.
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
		return cmd.Process.Kill()
	}
	return nil
}
