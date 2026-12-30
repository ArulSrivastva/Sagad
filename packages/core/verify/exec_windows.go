//go:build windows

package verify

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/internal/procgroup"
)

func runSubprocess(ctx context.Context, timeout time.Duration, rawCmd string, env []string) (stdoutStr, stderrStr string, err error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, "cmd", "/C", rawCmd)
	cmd.WaitDelay = 500 * time.Millisecond
	procgroup.Configure(cmd)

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
