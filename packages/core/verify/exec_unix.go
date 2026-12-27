//go:build !windows

package verify

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func runSubprocess(ctx context.Context, timeout time.Duration, rawCmd string, env []string) (stdoutStr, stderrStr string, err error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, "sh", "-c", rawCmd)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return cmd.Process.Kill()
	}

	outBuf := &cappedBuffer{max: maxSubprocessOutputBytes}
	errBuf := &cappedBuffer{max: maxSubprocessOutputBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf
	cmd.Env = env

	runErr := cmd.Run()
	if cctx.Err() == context.DeadlineExceeded {
		return outBuf.String(), errBuf.String(), fmt.Errorf("command timed out after %s: %s", timeout, rawCmd)
	}
	if runErr != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = strings.TrimSpace(outBuf.String())
		}
		if msg != "" {
			return outBuf.String(), errBuf.String(), fmt.Errorf("command failed (%v): %s", runErr, msg)
		}
		return outBuf.String(), errBuf.String(), fmt.Errorf("command failed: %w", runErr)
	}
	return outBuf.String(), errBuf.String(), nil
}
