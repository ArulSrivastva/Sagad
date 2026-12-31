//go:build !windows

// Package procgroup provides process-group/tree cleanup shared by the
// verify subprocess runner and the stdio MCP transport, so a timeout or
// context cancellation never orphans child processes.
package procgroup

import (
	"os/exec"
	"syscall"
)

// Configure puts cmd in its own process group and wires cmd.Cancel to
// kill the whole group. cmd must come from exec.CommandContext (Go
// rejects a non-nil Cancel otherwise). Call before cmd.Start.
func Configure(cmd *exec.Cmd) {
	ConfigureGroup(cmd)
	cmd.Cancel = func() error { return KillTree(cmd) }
}

// ConfigureGroup only puts cmd in its own process group, for callers
// that manage the lifecycle themselves and call KillTree explicitly.
func ConfigureGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// KillTree SIGKILLs cmd's entire process group.
func KillTree(cmd *exec.Cmd) error {
	if cmd.Process != nil && cmd.Process.Pid > 0 {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		return cmd.Process.Kill()
	}
	return nil
}
