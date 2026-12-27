package verify

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func runScriptMode(ctx context.Context, opts Options) (*Report, error) {
	if opts.ProbeCmd == "" || opts.ActCmd == "" || opts.UndoCmd == "" {
		return nil, errors.New("verify: --probe, --act, and --undo are all required in script mode")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	settle := time.Duration(opts.SettleMs) * time.Millisecond
	ignoreSet := make(map[string]bool, len(opts.IgnoreFields))
	for _, f := range opts.IgnoreFields {
		if t := strings.TrimSpace(f); t != "" {
			ignoreSet[t] = true
		}
	}

	report := &Report{ToolName: opts.ActCmd, Mode: ModeScript}

	execCmd := func(phase, rawCmd, callKey, actStdout string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(cctx, "cmd", "/C", rawCmd)
		} else {
			cmd = exec.CommandContext(cctx, "sh", "-c", rawCmd)
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		cmd.Env = append(os.Environ(),
			"SAGAD_CALL_KEY="+callKey,
			"SAGAD_PHASE="+phase,
			"SAGAD_ACT_STDOUT="+actStdout,
		)
		if err := cmd.Run(); err != nil {
			if cctx.Err() == context.DeadlineExceeded {
				return "", fmt.Errorf("command timed out after %s: %s", timeout, rawCmd)
			}
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = strings.TrimSpace(stdout.String())
			}
			if msg != "" {
				return stdout.String(), fmt.Errorf("command failed (%v): %s", err, msg)
			}
			return stdout.String(), fmt.Errorf("command failed: %w", err)
		}
		return stdout.String(), nil
	}

	probe := func(phase, callKey string) (string, any, error) {
		raw, err := execCmd(phase, opts.ProbeCmd, callKey, "")
		if err != nil {
			return "", nil, err
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return "", "", nil
		}
		var parsed any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			cleaned := stripIgnoredFields(parsed, ignoreSet)
			canon, _ := json.Marshal(cleaned)
			return string(canon), cleaned, nil
		}
		return trimmed, trimmed, nil
	}

	waitSettle := func() {
		if settle <= 0 {
			return
		}
		t := time.NewTimer(settle)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
	}

	var lastKey, lastActStdout, lastS0 string

	// Phase 1: HAPPY_PATH_ROUNDTRIP (S0 -> act -> S1 != S0 -> undo -> S2 == S0)
	report.Phases = append(report.Phases, runTimedPhase(PhaseHappyPathRoundtrip, func() (PhaseStatus, string, string, string) {
		key := newCallKey()
		lastKey = key
		s0, s0Val, err := probe("probe_s0", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("baseline probe S0 failed: %v", err), "", ""
		}
		lastS0 = s0
		actOut, err := execCmd("act", opts.ActCmd, key, "")
		if err != nil {
			afterErrDetail := fmt.Sprintf("act command failed: %v", err)
			if sAfter, _, pErr := probe("probe_after_act_error", key); pErr == nil {
				if sAfter != s0 {
					afterErrDetail = fmt.Sprintf("timeout-after-write: state mutated before failure/timeout (S0=%s S_after=%s): %v", s0, sAfter, err)
				} else {
					afterErrDetail = fmt.Sprintf("act failed without mutating probed state (S0=%s S_after=%s): %v", s0, sAfter, err)
				}
			}
			return StatusFail, afterErrDetail, s0, ""
		}
		lastActStdout = strings.TrimSpace(actOut)
		waitSettle()
		s1, _, err := probe("probe_s1", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-act probe S1 failed: %v", err), s0, ""
		}
		if s1 == s0 {
			return StatusFail, fmt.Sprintf("forward action did not mutate probed state: S0=%s S1=%s", s0, s1), s0, s1
		}
		if _, err := execCmd("undo", opts.UndoCmd, key, lastActStdout); err != nil {
			return StatusFail, fmt.Sprintf("undo command failed: %v", err), s0, s1
		}
		waitSettle()
		s2, s2Val, err := probe("probe_s2", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-undo probe S2 failed: %v", err), s0, ""
		}
		if s2 != s0 {
			return StatusFail, fmt.Sprintf("state not restored after undo: diff=%s", formatStateDiff(s0Val, s2Val, s0, s2)), s0, s2
		}
		if opts.ControlProbeCmd != "" {
			ctrlRaw, cErr := execCmd("control_probe", opts.ControlProbeCmd, key, "")
			if cErr != nil {
				return StatusFail, fmt.Sprintf("control probe failed: %v", cErr), s0, s2
			}
			sCtrl := strings.TrimSpace(ctrlRaw)
			var ctrlVal any
			if json.Unmarshal([]byte(sCtrl), &ctrlVal) == nil {
				cleaned := stripIgnoredFields(ctrlVal, ignoreSet)
				canon, _ := json.Marshal(cleaned)
				sCtrl = string(canon)
				ctrlVal = cleaned
			}
			if s2 != sCtrl {
				return StatusFail, fmt.Sprintf("post-undo state drifted from untouched control: diff=%s", formatStateDiff(ctrlVal, s2Val, sCtrl, s2)), sCtrl, s2
			}
		}
		return StatusPass, fmt.Sprintf("verified S0=%s -> S1=%s -> S2=%s", s0, s1, s2), s0, s2
	}))

	// Phase 2: IDEMPOTENT_UNDO_REPEAT (run undo a second time on already-restored state)
	report.Phases = append(report.Phases, runTimedPhase(PhaseIdempotentUndoRepeat, func() (PhaseStatus, string, string, string) {
		if lastKey == "" || lastS0 == "" {
			return StatusSkip, "skipped because HAPPY_PATH_ROUNDTRIP did not establish baseline", "", ""
		}
		if _, err := execCmd("undo_repeat", opts.UndoCmd, lastKey, lastActStdout); err != nil {
			return StatusFail, fmt.Sprintf("repeated undo failed: %v", err), lastS0, ""
		}
		waitSettle()
		s3, s3Val, err := probe("probe_s3", lastKey)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-repeat-undo probe S3 failed: %v", err), lastS0, ""
		}
		if s3 != lastS0 {
			return StatusFail, fmt.Sprintf("non-idempotent undo corrupted state: expected=%s got=%s", lastS0, s3), lastS0, s3
		}
		_ = s3Val
		return StatusPass, fmt.Sprintf("repeated undo remained idempotent (S3=%s)", s3), lastS0, s3
	}))

	// Phase 3: CLIENT_RETRY_DEDUP (run act twice with identical SAGAD_CALL_KEY)
	report.Phases = append(report.Phases, runTimedPhase(PhaseClientRetryDedup, func() (PhaseStatus, string, string, string) {
		key := newCallKey()
		s0, s0Val, err := probe("dedup_probe_s0", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("dedup baseline probe S0 failed: %v", err), "", ""
		}
		actOut1, err := execCmd("dedup_act_1", opts.ActCmd, key, "")
		if err != nil {
			return StatusFail, fmt.Sprintf("first act failed: %v", err), s0, ""
		}
		waitSettle()
		s1a, _, err := probe("dedup_probe_s1a", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("probe S1a after first act failed: %v", err), s0, ""
		}
		if _, err := execCmd("dedup_act_2", opts.ActCmd, key, ""); err != nil {
			return StatusFail, fmt.Sprintf("retry act with identical SAGAD_CALL_KEY failed: %v", err), s0, s1a
		}
		waitSettle()
		s1b, _, err := probe("dedup_probe_s1b", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("probe S1b after retry act failed: %v", err), s0, s1a
		}
		if s1a != s1b {
			return StatusFail, fmt.Sprintf("duplicate mutation on retry with same SAGAD_CALL_KEY: S1a=%s S1b=%s", s1a, s1b), s1a, s1b
		}
		if _, err := execCmd("dedup_undo", opts.UndoCmd, key, strings.TrimSpace(actOut1)); err != nil {
			return StatusFail, fmt.Sprintf("dedup undo failed: %v", err), s0, s1b
		}
		waitSettle()
		s2, s2Val, err := probe("dedup_probe_s2", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("dedup post-undo probe S2 failed: %v", err), s0, ""
		}
		if s2 != s0 {
			return StatusFail, fmt.Sprintf("dedup rollback leaked state: diff=%s", formatStateDiff(s0Val, s2Val, s0, s2)), s0, s2
		}
		return StatusPass, fmt.Sprintf("retry deduped (S1a==S1b=%s, restored S2=%s)", s1a, s2), s0, s2
	}))

	for _, skipped := range []PhaseName{
		PhaseMidForwardTimeout,
		PhaseConcurrentDriftCAS,
		PhaseMidCompensateRecovery,
		PhaseGuardOrGateBoundary,
	} {
		report.Phases = append(report.Phases, PhaseResult{
			Phase:  skipped,
			Status: StatusSkip,
			Detail: "requires gateway/manifest policy",
		})
	}

	report.finalize()
	return report, nil
}

func newCallKey() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "sagad_call_" + hex.EncodeToString(b[:])
}

func stripIgnoredFields(v any, ignore map[string]bool) any {
	if len(ignore) == 0 || v == nil {
		return v
	}
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if ignore[k] {
				continue
			}
			out[k] = stripIgnoredFields(val, ignore)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = stripIgnoredFields(item, ignore)
		}
		return out
	default:
		return v
	}
}

func formatStateDiff(beforeVal, afterVal any, beforeRaw, afterRaw string) string {
	bm, bok := beforeVal.(map[string]any)
	am, aok := afterVal.(map[string]any)
	if !bok || !aok {
		return fmt.Sprintf("S0=%s S2=%s", beforeRaw, afterRaw)
	}
	var diffs []string
	seen := map[string]bool{}
	for k, bv := range bm {
		seen[k] = true
		av, ok := am[k]
		bb, _ := json.Marshal(bv)
		ab, _ := json.Marshal(av)
		if !ok || string(bb) != string(ab) {
			diffs = append(diffs, fmt.Sprintf("%s: %s -> %s", k, string(bb), string(ab)))
		}
	}
	for k, av := range am {
		if seen[k] {
			continue
		}
		ab, _ := json.Marshal(av)
		diffs = append(diffs, fmt.Sprintf("%s: <absent> -> %s", k, string(ab)))
	}
	if len(diffs) == 0 {
		return fmt.Sprintf("S0=%s S2=%s", beforeRaw, afterRaw)
	}
	return strings.Join(diffs, ", ")
}
