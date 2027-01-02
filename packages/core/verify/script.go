package verify

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

type oddInputCase struct {
	label          string
	amount         string
	note           string
	expectExactInt string
	requireUTF8    bool
}

type splitMix64 struct {
	state uint64
}

func newSplitMix64(seed int64) *splitMix64 {
	if seed == 0 {
		seed = 1
	}
	return &splitMix64{state: uint64(seed)}
}

func (s *splitMix64) nextUint64() uint64 {
	s.state += 0x9e3779b97f4a7c15
	z := s.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (s *splitMix64) intn(n int) int {
	if n <= 1 {
		return 0
	}
	r := int(s.nextUint64() & 0x7fffffff)
	return r % n
}

func runScriptMode(ctx context.Context, opts Options, pf *PhaseFilter) (*Report, error) {
	if opts.ProbeCmd == "" || opts.ActCmd == "" || opts.UndoCmd == "" {
		return nil, errors.New("verify: --probe, --act, and --undo are all required in script mode")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	settle := time.Duration(opts.SettleMs) * time.Millisecond
	seed := opts.Seed
	if seed == 0 {
		seed = 1
	}

	report := &Report{ToolName: redact.Scrub(opts.ActCmd), Mode: ModeScript}

	var proxy *faultProxy
	if opts.FaultProxyUpstream != "" {
		p, err := newScriptFaultProxy(opts.FaultProxyUpstream)
		if err != nil {
			return nil, err
		}
		defer p.close()
		proxy = p
		if opts.tape != nil {
			opts.tape.attach(proxy)
		}
	}

	execCmd := func(phase, rawCmd, callKey, actStdout string, extraEnv ...string) (string, error) {
		env := append(os.Environ(), opts.ExtraEnv...)
		env = append(env,
			"SAGAD_CALL_KEY="+callKey,
			"SAGAD_PHASE="+phase,
			"SAGAD_ACT_STDOUT="+actStdout,
		)
		env = append(env, extraEnv...)
		// Probes keep talking to the upstream directly, so faults never hide
		// state. With a cassette they go through the proxy too, unfaulted, or a
		// replay would need the network.
		if isProbe := strings.Contains(phase, "probe"); proxy != nil && (!isProbe || opts.tape != nil) {
			proxy.probing.Store(isProbe)
			proxy.undoing.Store(strings.Contains(phase, "undo"))
			env = append(env, faultProxyEnv+"="+proxy.url())
		}
		outStr, _, err := runSubprocess(ctx, timeout, rawCmd, env)
		return outStr, err
	}

	probe := func(phase, callKey string) (string, any, error) {
		raw, err := execCmd(phase, opts.ProbeCmd, callKey, "")
		if err != nil {
			return "", nil, err
		}
		canon, val := ParseNormalizedState(raw, opts.IgnoreFields)
		return canon, val, nil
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

	ensureLeftovers := func(reasonCode string, diffs []leftovers.ResidualItem, undone []string, rec string) {
		if report.Leftovers == nil {
			report.Leftovers = &leftovers.Report{
				Target: redact.Scrub(opts.ActCmd),
			}
		}
		if report.Leftovers.ReasonCode == "" && reasonCode != "" {
			report.Leftovers.ReasonCode = reasonCode
		}
		report.Leftovers.ResidualDiffs = append(report.Leftovers.ResidualDiffs, diffs...)
		report.Leftovers.Undone = append(report.Leftovers.Undone, undone...)
		if rec != "" {
			report.Leftovers.Recommendations = append(report.Leftovers.Recommendations, rec)
		}
	}

	var lastKey, lastActStdout, lastS0 string
	compRule := strings.TrimSpace(opts.CompensationRule)
	var lastS2Class EffectClass

	// Phase 1: HAPPY_PATH_ROUNDTRIP (S0 -> act -> S1 != S0 -> undo -> S2 == S0 or compensated)
	happyPathRan := appendPhaseIfSelected(report, pf, PhaseHappyPathRoundtrip, func() (PhaseStatus, string, string, string) {
		key := opts.newCallKey()
		lastKey = key
		s0, s0Val, err := probe("probe_s0", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("baseline probe S0 failed: %v", err), "", ""
		}
		lastS0 = s0
		var c0 string
		var c0Val any
		if opts.ControlProbeCmd != "" {
			ctrlRaw, cErr := execCmd("control_probe_c0", opts.ControlProbeCmd, key, "")
			if cErr != nil {
				return StatusFail, fmt.Sprintf("baseline control probe C0 failed: %v", cErr), s0, ""
			}
			c0, c0Val = ParseNormalizedState(ctrlRaw, opts.IgnoreFields)
		}
		actOut, err := execCmd("act", opts.ActCmd, key, "")
		if err != nil {
			afterErrDetail := fmt.Sprintf("act command failed: %v", err)
			if sAfter, sAfterVal, pErr := probe("probe_after_act_error", key); pErr == nil {
				if sAfter != s0 {
					diffs, diffStr := ComputeStateDiffs(s0Val, sAfterVal, s0, sAfter)
					ensureLeftovers("TIMEOUT_AFTER_WRITE", diffs, nil, "Target mutated state during failing/timed-out act; ensure act rolls back atomically or undo reconciles partial writes.")
					afterErrDetail = fmt.Sprintf("timeout-after-write: state mutated before failure/timeout (%s): %v", diffStr, err)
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
			reason := "UNDO_FAILED"
			if looksLikePermissionDenied(err.Error()) {
				reason = "UNDO_PERMISSION_DENIED"
			}
			sAfter, sAfterVal, pErr := probe("probe_after_undo_err", key)
			if pErr == nil && sAfter != s0 {
				diffs, _ := ComputeStateDiffs(s0Val, sAfterVal, s0, sAfter)
				ensureLeftovers(reason, diffs, nil, "Undo command failed while leaving target modified; inspect residual state.")
			} else {
				ensureLeftovers(reason, []leftovers.ResidualItem{{Path: "$", Want: s0, Got: err.Error()}}, nil, "Inspect undo credentials and target permissions.")
			}
			return StatusFail, fmt.Sprintf("undo command failed: %v", err), s0, s1
		}
		waitSettle()
		s2, s2Val, err := probe("probe_s2", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-undo probe S2 failed: %v", err), s0, ""
		}
		if s2 != s0 {
			if compRule != "" {
				ok, compMsg, cErr := evalCompensationRule(compRule, s0Val, s2Val)
				if cErr != nil {
					lastS2Class = EffectLeftOver
					return StatusFail, fmt.Sprintf("invalid compensation rule: %v", cErr), s0, s2
				}
				if ok {
					lastS2Class = EffectCompensated
					return StatusPass, fmt.Sprintf("verified COMPENSATED (%s): S0=%s -> S1=%s -> S2=%s", compMsg, s0, s1, s2), s0, s2
				}
				lastS2Class = EffectLeftOver
				diffs, diffStr := ComputeStateDiffs(s0Val, s2Val, s0, s2)
				ensureLeftovers("RESIDUAL_STATE_AFTER_UNDO", diffs, nil, fmt.Sprintf("Compensation rule failed (%s); fix undo reversal entry.", compMsg))
				return StatusFail, fmt.Sprintf("compensation rule failed (%s): diff=%s", compMsg, diffStr), s0, s2
			}
			lastS2Class = EffectLeftOver
			diffs, diffStr := ComputeStateDiffs(s0Val, s2Val, s0, s2)
			ensureLeftovers("RESIDUAL_STATE_AFTER_UNDO", diffs, nil, "Fix undo implementation so every mutated field returns to baseline S0.")
			return StatusFail, fmt.Sprintf("state not restored after undo: diff=%s", diffStr), s0, s2
		}
		if opts.ControlProbeCmd != "" {
			ctrlRaw, cErr := execCmd("control_probe_c2", opts.ControlProbeCmd, key, "")
			if cErr != nil {
				return StatusFail, fmt.Sprintf("post-undo control probe C2 failed: %v", cErr), c0, s2
			}
			c2, c2Val := ParseNormalizedState(ctrlRaw, opts.IgnoreFields)
			if c2 != c0 {
				lastS2Class = EffectLeftOver
				diffs, diffStr := ComputeStateDiffs(c0Val, c2Val, c0, c2)
				ensureLeftovers("CONTROL_DRIFT", diffs, nil, "Ensure act/undo does not mutate untouched control records.")
				return StatusFail, fmt.Sprintf("untouched control drifted after act/undo: diff=%s", diffStr), c0, c2
			}
		}
		lastS2Class = EffectRestored
		return StatusPass, fmt.Sprintf("verified S0=%s -> S1=%s -> S2=%s", s0, s1, s2), s0, s2
	})
	if happyPathRan && len(report.Phases) > 0 && lastS2Class != "" {
		report.Phases[len(report.Phases)-1].EffectClass = lastS2Class
	}

	// Phase 2: IDEMPOTENT_UNDO_REPEAT (run undo a second time on already-restored state)
	appendPhaseIfSelected(report, pf, PhaseIdempotentUndoRepeat, func() (PhaseStatus, string, string, string) {
		if happyPathRan {
			if lastKey == "" || lastS0 == "" {
				return StatusSkip, "skipped because HAPPY_PATH_ROUNDTRIP did not establish baseline", "", ""
			}
		} else {
			key := opts.newCallKey()
			s0, s0Val, err := probe("idempotent_setup_s0", key)
			if err != nil {
				return StatusFail, fmt.Sprintf("baseline probe S0 failed: %v", err), "", ""
			}
			actOut, err := execCmd("idempotent_setup_act", opts.ActCmd, key, "")
			if err != nil {
				return StatusFail, fmt.Sprintf("setup act failed: %v", err), s0, ""
			}
			waitSettle()
			trimmedOut := strings.TrimSpace(actOut)
			if _, err := execCmd("idempotent_setup_undo", opts.UndoCmd, key, trimmedOut); err != nil {
				return StatusFail, fmt.Sprintf("setup undo failed: %v", err), s0, ""
			}
			waitSettle()
			s2, s2Val, err := probe("idempotent_setup_s2", key)
			if err != nil {
				return StatusFail, fmt.Sprintf("setup post-undo probe S2 failed: %v", err), s0, ""
			}
			if s2 != s0 {
				compOK := false
				if compRule != "" {
					if ok, _, cErr := evalCompensationRule(compRule, s0Val, s2Val); cErr == nil && ok {
						compOK = true
					}
				}
				if !compOK {
					diffs, diffStr := ComputeStateDiffs(s0Val, s2Val, s0, s2)
					ensureLeftovers("RESIDUAL_STATE_AFTER_UNDO", diffs, nil, "Initial undo must restore state before testing idempotent undo repeat.")
					return StatusFail, fmt.Sprintf("setup undo did not restore baseline S0: diff=%s", diffStr), s0, s2
				}
			}
			lastKey = key
			lastActStdout = trimmedOut
			lastS0 = s0
		}
		_, s0Val := ParseNormalizedState(lastS0, opts.IgnoreFields)
		if _, err := execCmd("undo_repeat", opts.UndoCmd, lastKey, lastActStdout); err != nil {
			return StatusFail, fmt.Sprintf("repeated undo failed: %v", err), lastS0, ""
		}
		waitSettle()
		s3, s3Val, err := probe("probe_s3", lastKey)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-repeat-undo probe S3 failed: %v", err), lastS0, ""
		}
		if s3 != lastS0 {
			if compRule != "" {
				if ok, compMsg, cErr := evalCompensationRule(compRule, s0Val, s3Val); cErr == nil && ok {
					return StatusPass, fmt.Sprintf("repeated undo remained COMPENSATED (%s, S3=%s)", compMsg, s3), lastS0, s3
				}
			}
			diffs, diffStr := ComputeStateDiffs(s0Val, s3Val, lastS0, s3)
			ensureLeftovers("NON_IDEMPOTENT_UNDO", diffs, []string{"undo_1"}, "Guard undo with an idempotency token so repeated runs are no-ops.")
			return StatusFail, fmt.Sprintf("non-idempotent undo corrupted state: diff=%s", diffStr), lastS0, s3
		}
		return StatusPass, fmt.Sprintf("repeated undo remained idempotent (S3=%s)", s3), lastS0, s3
	})
	if n := len(report.Phases); n > 0 && report.Phases[n-1].Phase == PhaseIdempotentUndoRepeat {
		switch {
		case report.Phases[n-1].Status == StatusPass && strings.Contains(report.Phases[n-1].Detail, "COMPENSATED"):
			report.Phases[n-1].EffectClass = EffectCompensated
		case report.Phases[n-1].Status == StatusPass:
			report.Phases[n-1].EffectClass = EffectRestored
		case report.Phases[n-1].Status == StatusFail:
			report.Phases[n-1].EffectClass = EffectLeftOver
		}
	}

	// Phase 3: CLIENT_RETRY_DEDUP (run act twice with identical SAGAD_CALL_KEY)
	appendPhaseIfSelected(report, pf, PhaseClientRetryDedup, func() (PhaseStatus, string, string, string) {
		key := opts.newCallKey()
		s0, s0Val, err := probe("dedup_probe_s0", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("dedup baseline probe S0 failed: %v", err), "", ""
		}
		actOut1, err := execCmd("dedup_act_1", opts.ActCmd, key, "")
		if err != nil {
			return StatusFail, fmt.Sprintf("first act failed: %v", err), s0, ""
		}
		waitSettle()
		s1a, s1aVal, err := probe("dedup_probe_s1a", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("probe S1a after first act failed: %v", err), s0, ""
		}
		if _, err := execCmd("dedup_act_2", opts.ActCmd, key, ""); err != nil {
			return StatusFail, fmt.Sprintf("retry act with identical SAGAD_CALL_KEY failed: %v", err), s0, s1a
		}
		waitSettle()
		s1b, s1bVal, err := probe("dedup_probe_s1b", key)
		if err != nil {
			return StatusFail, fmt.Sprintf("probe S1b after retry act failed: %v", err), s0, s1a
		}
		if s1a != s1b {
			diffs, diffStr := ComputeStateDiffs(s1aVal, s1bVal, s1a, s1b)
			ensureLeftovers("DUPLICATE_RETRY_MUTATION", diffs, nil, "Deduplicate forward mutations by SAGAD_CALL_KEY.")
			return StatusFail, fmt.Sprintf("duplicate mutation on retry with same SAGAD_CALL_KEY: %s", diffStr), s1a, s1b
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
			if compRule != "" {
				if ok, compMsg, cErr := evalCompensationRule(compRule, s0Val, s2Val); cErr == nil && ok {
					return StatusPass, fmt.Sprintf("retry deduped and COMPENSATED (%s, S1a==S1b=%s, S2=%s)", compMsg, s1a, s2), s0, s2
				}
			}
			diffs, diffStr := ComputeStateDiffs(s0Val, s2Val, s0, s2)
			ensureLeftovers("DEDUP_ROLLBACK_LEAK", diffs, nil, "Ensure undo cleanly reverts deduplicated calls.")
			return StatusFail, fmt.Sprintf("dedup rollback leaked state: diff=%s", diffStr), s0, s2
		}
		return StatusPass, fmt.Sprintf("retry deduped (S1a==S1b=%s, restored S2=%s)", s1a, s2), s0, s2
	})
	if n := len(report.Phases); n > 0 && report.Phases[n-1].Phase == PhaseClientRetryDedup {
		switch {
		case report.Phases[n-1].Status == StatusPass && strings.Contains(report.Phases[n-1].Detail, "COMPENSATED"):
			report.Phases[n-1].EffectClass = EffectCompensated
		case report.Phases[n-1].Status == StatusPass:
			report.Phases[n-1].EffectClass = EffectRestored
		case report.Phases[n-1].Status == StatusFail:
			report.Phases[n-1].EffectClass = EffectLeftOver
		}
	}

	// Phase 4: LATE_UNDO_REPLAY (replay undo after key expiration with fresh call key)
	appendPhaseIfSelected(report, pf, PhaseLateUndoReplay, func() (PhaseStatus, string, string, string) {
		if !opts.Torture {
			return StatusSkip, "enable --torture to run LATE_UNDO_REPLAY", "", ""
		}
		k1 := opts.newCallKey()
		s0, s0Val, err := probe("late_replay_s0", k1)
		if err != nil {
			return StatusFail, fmt.Sprintf("baseline probe failed: %v", err), "", ""
		}
		actOut, err := execCmd("late_replay_act", opts.ActCmd, k1, "")
		if err != nil {
			return StatusFail, fmt.Sprintf("forward act failed: %v", err), s0, ""
		}
		waitSettle()
		if _, err := execCmd("late_replay_undo_1", opts.UndoCmd, k1, strings.TrimSpace(actOut)); err != nil {
			return StatusFail, fmt.Sprintf("initial undo failed: %v", err), s0, ""
		}
		waitSettle()
		s2, s2Val, err := probe("late_replay_s2", k1)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-undo probe failed: %v", err), s0, ""
		}
		if s2 != s0 {
			diffs, diffStr := ComputeStateDiffs(s0Val, s2Val, s0, s2)
			ensureLeftovers("LATE_UNDO_BASELINE_LEAK", diffs, nil, "Initial undo failed before testing late replay.")
			return StatusFail, fmt.Sprintf("initial undo did not restore S0: diff=%s", diffStr), s0, s2
		}
		k2 := opts.newCallKey()
		replayEnv := []string{
			"SAGAD_REPLAY_EXPIRED_KEY=1",
			"SAGAD_ORIGINAL_CALL_KEY=" + k1,
		}
		replayErr := error(nil)
		_, replayErr = execCmd("late_undo_replay", opts.UndoCmd, k2, strings.TrimSpace(actOut), replayEnv...)
		waitSettle()
		s3, s3Val, err := probe("late_replay_s3", k2)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-replay probe failed: %v", err), s0, ""
		}
		if s3 != s0 {
			diffs, diffStr := ComputeStateDiffs(s0Val, s3Val, s0, s3)
			ensureLeftovers("LATE_UNDO_REPLAY_DRIFT", diffs, []string{k1}, "Verify target state precondition before subtracting/reversing when key TTL expires.")
			return StatusFail, fmt.Sprintf("late undo replay after key expiry corrupted state: diff=%s", diffStr), s0, s3
		}
		if replayErr != nil {
			lower := strings.ToLower(replayErr.Error())
			if !strings.Contains(lower, "expired") && !strings.Contains(lower, "already") && !strings.Contains(lower, "idempotent") {
				return StatusFail, fmt.Sprintf("late undo replay failed unexpectedly: %v", replayErr), s0, s3
			}
		}
		return StatusPass, fmt.Sprintf("late undo replay with expired key preserved S0=%s", s3), s0, s3
	})

	// Phase 5: ODD_INPUTS_AND_CHAINS (max int64 precision, 0, -1, empty/whitespace, Unicode/emoji, seeded multi-step chain)
	appendPhaseIfSelected(report, pf, PhaseOddInputsAndChains, func() (PhaseStatus, string, string, string) {
		if !opts.Torture {
			return StatusSkip, "enable --torture to run ODD_INPUTS_AND_CHAINS", "", ""
		}
		prng := newSplitMix64(seed)
		cases := []oddInputCase{
			{label: "max_js_safe_int_plus_1", amount: "9007199254740993", note: "exact_int64", expectExactInt: "9007199254740993"},
			{label: "zero_amount", amount: "0", note: "zero"},
			{label: "negative_amount", amount: "-1", note: "negative"},
			{label: "empty_note", amount: "10", note: ""},
			{label: "whitespace_note", amount: "10", note: "   "},
			{label: "unicode_emoji_rtl_cyrillic", amount: "10", note: "refund 🔥🚀💳 — тест — مرحبا", requireUTF8: true},
		}

		distinctS1 := make(map[string]struct{}, len(cases))
		sawPayloadAck := false
		var firstS1, lastS1 string

		for _, tc := range cases {
			k := opts.newCallKey()
			payloadBytes, _ := json.Marshal(map[string]any{
				"amount": json.RawMessage(tc.amount),
				"note":   tc.note,
				"label":  tc.label,
			})
			oddEnv := []string{
				"SAGAD_INPUT_PAYLOAD=" + string(payloadBytes),
				"SAGAD_TEST_INPUT_JSON=" + string(payloadBytes),
				"SAGAD_TEST_INT=" + tc.amount,
				"SAGAD_TEST_NOTE=" + tc.note,
				"SAGAD_TEST_LABEL=" + tc.label,
			}
			s0, s0Val, err := probe("odd_probe_s0_"+tc.label, k)
			if err != nil {
				return StatusFail, fmt.Sprintf("odd case %s baseline probe failed: %v", tc.label, err), "", ""
			}
			actOut, err := execCmd("odd_act_"+tc.label, opts.ActCmd, k, "", oddEnv...)
			if err != nil {
				return StatusFail, fmt.Sprintf("odd case %s act failed: %v", tc.label, err), s0, ""
			}
			waitSettle()
			s1, s1Val, err := probe("odd_probe_s1_"+tc.label, k)
			if err != nil {
				return StatusFail, fmt.Sprintf("odd case %s S1 probe failed: %v", tc.label, err), s0, ""
			}
			if firstS1 == "" {
				firstS1 = s1
			}
			lastS1 = s1
			distinctS1[s1] = struct{}{}
			if strings.Contains(actOut, "9007199254740993") || strings.Contains(s1, "9007199254740993") ||
				(tc.note != "" && strings.TrimSpace(tc.note) != "" && (strings.Contains(s1, tc.note) || strings.Contains(actOut, tc.note))) {
				sawPayloadAck = true
			}
			if tc.expectExactInt != "" && jsonHasNumberPrecisionLoss(s1Val, tc.expectExactInt) {
				ensureLeftovers("NUMERIC_PRECISION_LOSS", []leftovers.ResidualItem{{Path: "$.balance_or_amount", Want: tc.expectExactInt, Got: s1}}, nil, "Decode JSON numbers with json.Number / int64 instead of float64.")
				return StatusFail, fmt.Sprintf("odd case %s suffered int64/float64 precision loss in S1=%s", tc.label, s1), tc.expectExactInt, s1
			}
			if tc.requireUTF8 && (!utf8.ValidString(s1) || strings.ContainsRune(s1, '\ufffd')) {
				ensureLeftovers("UNICODE_CORRUPTION", []leftovers.ResidualItem{{Path: "$", Want: tc.note, Got: s1}}, nil, "Preserve UTF-8 / emoji / multibyte strings losslessly.")
				return StatusFail, fmt.Sprintf("odd case %s corrupted UTF-8 / Unicode bytes in S1=%s", tc.label, s1), tc.note, s1
			}
			if _, err := execCmd("odd_undo_"+tc.label, opts.UndoCmd, k, strings.TrimSpace(actOut), oddEnv...); err != nil {
				return StatusFail, fmt.Sprintf("odd case %s undo failed: %v", tc.label, err), s0, s1
			}
			waitSettle()
			s2, s2Val, err := probe("odd_probe_s2_"+tc.label, k)
			if err != nil {
				return StatusFail, fmt.Sprintf("odd case %s S2 probe failed: %v", tc.label, err), s0, ""
			}
			if s2 != s0 {
				diffs, diffStr := ComputeStateDiffs(s0Val, s2Val, s0, s2)
				ensureLeftovers("ODD_INPUT_RESIDUAL", diffs, nil, fmt.Sprintf("Fix act/undo handling for edge input %q.", tc.label))
				return StatusFail, fmt.Sprintf("odd case %s leaked state after undo: %s", tc.label, diffStr), s0, s2
			}
		}
		if len(distinctS1) <= 1 && !sawPayloadAck {
			return StatusUnverified, "target script did not demonstrate sensitivity to SAGAD_INPUT_PAYLOAD; odd inputs were not exercised", firstS1, lastS1
		}

		// Seeded 3-step forward chain rolled back in strict LIFO order.
		chainLen := 3
		chainIndices := []int{0, 1, 2}
		for i := len(chainIndices) - 1; i > 0; i-- {
			j := prng.intn(i + 1)
			chainIndices[i], chainIndices[j] = chainIndices[j], chainIndices[i]
		}
		chainAmounts := []int{17, 29, 43}
		chainS0, chainS0Val, err := probe("odd_chain_s0", "chain")
		if err != nil {
			return StatusFail, fmt.Sprintf("chain baseline probe failed: %v", err), "", ""
		}
		type chainRec struct {
			key    string
			env    []string
			stdout string
		}
		executed := make([]chainRec, 0, chainLen)
		for stepIdx, idx := range chainIndices {
			k := opts.newCallKey()
			amtStr := strconv.Itoa(chainAmounts[idx])
			payloadBytes, _ := json.Marshal(map[string]any{
				"amount": json.RawMessage(amtStr),
				"note":   fmt.Sprintf("chain_step_%d_seed_%d", stepIdx, seed),
			})
			env := []string{
				"SAGAD_INPUT_PAYLOAD=" + string(payloadBytes),
				"SAGAD_TEST_INPUT_JSON=" + string(payloadBytes),
				"SAGAD_TEST_INT=" + amtStr,
				"SAGAD_SEED=" + strconv.FormatInt(seed, 10),
			}
			out, aErr := execCmd(fmt.Sprintf("odd_chain_act_%d", stepIdx), opts.ActCmd, k, "", env...)
			if aErr != nil {
				return StatusFail, fmt.Sprintf("chain step %d failed: %v", stepIdx, aErr), chainS0, ""
			}
			executed = append(executed, chainRec{key: k, env: env, stdout: strings.TrimSpace(out)})
		}
		waitSettle()
		for i := len(executed) - 1; i >= 0; i-- {
			rec := executed[i]
			if _, uErr := execCmd(fmt.Sprintf("odd_chain_undo_%d", i), opts.UndoCmd, rec.key, rec.stdout, rec.env...); uErr != nil {
				return StatusFail, fmt.Sprintf("chain reverse undo step %d failed: %v", i, uErr), chainS0, ""
			}
		}
		waitSettle()
		chainS2, chainS2Val, err := probe("odd_chain_s2", "chain")
		if err != nil {
			return StatusFail, fmt.Sprintf("chain post-undo probe failed: %v", err), chainS0, ""
		}
		if chainS2 != chainS0 {
			diffs, diffStr := ComputeStateDiffs(chainS0Val, chainS2Val, chainS0, chainS2)
			ensureLeftovers("CHAIN_ROLLBACK_LEAK", diffs, nil, fmt.Sprintf("Reproduce with --seed=%d and fix multi-step LIFO rollback.", seed))
			return StatusFail, fmt.Sprintf("seeded chain (seed=%d) failed LIFO rollback: %s", seed, diffStr), chainS0, chainS2
		}

		return StatusPass, fmt.Sprintf("passed %d odd input cases + %d-step seeded LIFO chain (seed=%d)", len(cases), chainLen, seed), chainS0, chainS2
	})

	// Phase 6: CONCURRENT_AGENT_SURVIVAL (Agent A act -> concurrent Agent B act -> Agent A undo preserves B)
	appendPhaseIfSelected(report, pf, PhaseConcurrentAgentSurvival, func() (PhaseStatus, string, string, string) {
		if opts.ConcurrentActCmd == "" {
			return StatusSkip, "no --concurrent-act command supplied", "", ""
		}
		keyA := opts.newCallKey()
		keyB := opts.newCallKey()
		s0, s0Val, err := probe("concurrent_s0", keyA)
		if err != nil {
			return StatusFail, fmt.Sprintf("baseline probe S0 failed: %v", err), "", ""
		}
		actOutA, err := execCmd("concurrent_agent_a_act", opts.ActCmd, keyA, "")
		if err != nil {
			return StatusFail, fmt.Sprintf("Agent A act failed: %v", err), s0, ""
		}
		waitSettle()
		s1, s1Val, err := probe("concurrent_s1", keyA)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-Agent-A probe failed: %v", err), s0, ""
		}
		if _, err := execCmd("concurrent_agent_b_act", opts.ConcurrentActCmd, keyB, ""); err != nil {
			return StatusFail, fmt.Sprintf("concurrent Agent B act failed: %v", err), s1, ""
		}
		waitSettle()
		sAB, sABVal, err := probe("concurrent_sAB", keyB)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-Agent-B probe failed: %v", err), s1, ""
		}

		_, undoErr := execCmd("concurrent_agent_a_undo", opts.UndoCmd, keyA, strings.TrimSpace(actOutA))
		waitSettle()
		sAfter, sAfterVal, pErr := probe("concurrent_sAfter", keyA)
		if pErr != nil {
			return StatusFail, fmt.Sprintf("post-Agent-A-undo probe failed: %v", pErr), sAB, ""
		}
		if undoErr != nil {
			lower := strings.ToLower(undoErr.Error())
			if sAfter == sAB && (strings.Contains(lower, "drift") || strings.Contains(lower, "conflict") || strings.Contains(lower, "cas") || strings.Contains(lower, "412")) {
				return StatusPass, fmt.Sprintf("concurrent Agent B mutation safely fenced via CAS/drift error without clobbering (state=%s)", sAfter), sAB, sAfter
			}
			diffs, _ := ComputeStateDiffs(sABVal, sAfterVal, sAB, sAfter)
			ensureLeftovers("CONCURRENT_UNDO_FAILED", diffs, nil, "Use optimistic CAS or compensating deltas so concurrent Agent B mutations are not failed unexpectedly.")
			return StatusFail, fmt.Sprintf("Agent A undo failed under concurrency: %v", undoErr), sAB, sAfter
		}
		if sAB != s1 && sAfter == s0 {
			diffs, diffStr := ComputeStateDiffs(sABVal, sAfterVal, sAB, sAfter)
			ensureLeftovers("CONCURRENT_AGENT_CLOBBERED", diffs, []string{"agent_a"}, "Replace blind S0 snapshot overwrites with field/delta compensation or CAS precondition checks.")
			return StatusFail, fmt.Sprintf("Agent A undo blindly overwritten/clobbered concurrent Agent B work back to S0 (%s)", diffStr), sAB, sAfter
		}
		if clobbered := findClobberedAgentBFields(s0Val, s1Val, sABVal, sAfterVal); len(clobbered) > 0 {
			ensureLeftovers("CONCURRENT_AGENT_CLOBBERED", clobbered, []string{"agent_a"}, "Replace blind snapshot restoration with compensating deltas or optimistic CAS.")
			return StatusFail, fmt.Sprintf("Agent A undo clobbered concurrent Agent B fields: %s=%s", clobbered[0].Path, clobbered[0].Got), sAB, sAfter
		}
		if sAfter == sAB {
			ensureLeftovers("NOOP_UNDO_UNDER_CONCURRENCY", []leftovers.ResidualItem{{Path: "$", Want: "agent_a_reverted", Got: sAfter}}, nil, "Undo was a no-op under concurrency.")
			return StatusFail, fmt.Sprintf("Agent A undo was a no-op (state stayed at S_AB=%s)", sAB), sAB, sAfter
		}
		return StatusPass, fmt.Sprintf("Agent A undo cleanly reverted its delta while preserving Agent B changes (S_AB=%s -> S_after=%s)", sAB, sAfter), sAB, sAfter
	})

	if proxy != nil {
		appendPhaseIfSelected(report, pf, PhaseMidForwardTimeout, func() (PhaseStatus, string, string, string) {
			k := opts.newCallKey()
			s0, s0Val, err := probe("timeout_probe_s0", k)
			if err != nil {
				return StatusFail, fmt.Sprintf("baseline probe failed: %v", err), "", ""
			}
			seen := proxy.forwardsObserved.Load()
			proxy.dropNextForward.Store(true)
			actOut, actErr := execCmd("timeout_act", opts.ActCmd, k, "")
			proxy.dropNextForward.Store(false)
			if proxy.forwardsObserved.Load() == seen {
				return StatusUnverified, "act sent no mutating request through " + faultProxyEnv, s0, ""
			}
			waitSettle()
			s1, _, err := probe("timeout_probe_s1", k)
			if err != nil {
				return StatusFail, fmt.Sprintf("post-timeout probe failed: %v", err), s0, ""
			}
			if s1 == s0 {
				return StatusUnverified, "upstream did not commit before the 504; nothing to undo", s0, s1
			}
			_, undoErr := execCmd("timeout_undo", opts.UndoCmd, k, strings.TrimSpace(actOut))
			waitSettle()
			s2, s2Val, err := probe("timeout_probe_s2", k)
			if err != nil {
				return StatusFail, fmt.Sprintf("post-undo probe failed: %v", err), s0, ""
			}
			if s2 != s0 {
				diffs, diffStr := ComputeStateDiffs(s0Val, s2Val, s0, s2)
				ensureLeftovers("TIMEOUT_AFTER_WRITE", diffs, nil, "Make undo reconcile by SAGAD_CALL_KEY when act gets no response.")
				return StatusFail, fmt.Sprintf("timeout-after-write left state behind: %s", diffStr), s0, s2
			}
			if undoErr != nil {
				return StatusFail, fmt.Sprintf("undo failed after timeout-after-write: %v", undoErr), s0, s2
			}
			if actErr == nil {
				return StatusFail, "act exited 0 on a 504 gateway timeout (swallowed unknown outcome)", s0, s2
			}
			return StatusPass, "504 after commit was reported by act and reconciled by undo", s0, s2
		})
	}

	// Phase 7: MIDFLIGHT_PERMISSION_REVOKE (inject revoked auth on undo; fail on silent 401/403 swallow)
	appendPhaseIfSelected(report, pf, PhaseMidflightPermissionRevoke, func() (PhaseStatus, string, string, string) {
		if !opts.Torture && proxy == nil {
			return StatusSkip, "enable --torture to run MIDFLIGHT_PERMISSION_REVOKE", "", ""
		}
		k := opts.newCallKey()
		s0, s0Val, err := probe("revoke_s0", k)
		if err != nil {
			return StatusFail, fmt.Sprintf("baseline probe failed: %v", err), "", ""
		}
		actOut, err := execCmd("revoke_act", opts.ActCmd, k, "")
		if err != nil {
			return StatusFail, fmt.Sprintf("forward act failed: %v", err), s0, ""
		}
		waitSettle()
		s1, s1Val, err := probe("revoke_s1", k)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-act probe failed: %v", err), s0, ""
		}
		if s1 == s0 {
			return StatusFail, fmt.Sprintf("forward act did not mutate state: S0=%s S1=%s", s0, s1), s0, s1
		}

		var served int64
		if proxy != nil {
			served = proxy.revocationsServed.Load()
			proxy.revokeUndoAuth.Store(true)
		}
		_, revokeErr := execCmd("revoke_undo", opts.UndoCmd, k, strings.TrimSpace(actOut), "SAGAD_SIMULATE_REVOKE_AUTH=1")
		if proxy != nil {
			proxy.revokeUndoAuth.Store(false)
		}
		waitSettle()
		sMid, sMidVal, pErr := probe("revoke_sMid", k)
		if pErr != nil {
			return StatusFail, fmt.Sprintf("post-revoked-undo probe failed: %v", pErr), s0, ""
		}

		if proxy != nil && proxy.revocationsServed.Load() == served {
			// The 403 was never delivered, so this run proves nothing.
			if sMid != s0 {
				_, _ = execCmd("revoke_cleanup_undo", opts.UndoCmd, k, strings.TrimSpace(actOut))
			}
			return StatusUnverified, "undo sent no mutating request through " + faultProxyEnv, s0, sMid
		}

		if revokeErr == nil {
			if sMid == s0 && proxy != nil {
				return StatusUnverified, "state restored despite 403; undo writes around " + faultProxyEnv, s0, sMid
			}
			if sMid == s0 {
				return StatusSkip, "script has no auth-revocation simulation hook; state restored cleanly", s0, sMid
			}
			diffs, diffStr := ComputeStateDiffs(s0Val, sMidVal, s0, sMid)
			ensureLeftovers("UNDO_PERMISSION_DENIED", diffs, nil, "Fail loudly (exit non-zero with UNDO_PERMISSION_DENIED) on HTTP 401/403 instead of returning exit 0 with un-reverted state.")
			// Best-effort cleanup with normal auth.
			_, _ = execCmd("revoke_cleanup_undo", opts.UndoCmd, k, strings.TrimSpace(actOut))
			return StatusFail, fmt.Sprintf("UNDO_PERMISSION_DENIED: undo exited 0 (swallowed revoked auth) while leaving un-reverted state (%s)", diffStr), s0, sMid
		}

		if !looksLikePermissionDenied(revokeErr.Error()) {
			diffs, diffStr := ComputeStateDiffs(s0Val, sMidVal, s0, sMid)
			ensureLeftovers("UNDO_PERMISSION_DENIED", diffs, nil, "Return clear UNDO_PERMISSION_DENIED / HTTP 401/403 diagnostic when undo lacks permission.")
			_, _ = execCmd("revoke_cleanup_undo", opts.UndoCmd, k, strings.TrimSpace(actOut))
			return StatusFail, fmt.Sprintf("undo failed under revoked auth without clear UNDO_PERMISSION_DENIED signal (%s): %v", diffStr, revokeErr), s1, sMid
		}
		if sMid != s1 && sMid != s0 {
			diffs, diffStr := ComputeStateDiffs(s1Val, sMidVal, s1, sMid)
			ensureLeftovers("UNDO_PERMISSION_DENIED", diffs, nil, "Do not partially mutate target when undo authorization fails.")
			return StatusFail, fmt.Sprintf("revoked-auth undo partially corrupted state (%s)", diffStr), s1, sMid
		}

		// Restore auth and confirm undo recovers cleanly back to S0.
		if _, cleanErr := execCmd("revoke_recover_undo", opts.UndoCmd, k, strings.TrimSpace(actOut)); cleanErr != nil {
			diffs, _ := ComputeStateDiffs(s0Val, sMidVal, s0, sMid)
			ensureLeftovers("UNDO_PERMISSION_DENIED", diffs, nil, "Recovery undo failed even after auth was restored.")
			return StatusFail, fmt.Sprintf("recovery undo after auth restore failed: %v", cleanErr), s1, sMid
		}
		waitSettle()
		s2, s2Val, err := probe("revoke_s2", k)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-recovery probe failed: %v", err), s0, ""
		}
		if s2 != s0 {
			diffs, diffStr := ComputeStateDiffs(s0Val, s2Val, s0, s2)
			ensureLeftovers("UNDO_PERMISSION_DENIED", diffs, nil, "Ensure target recovers back to S0 once undo permission is restored.")
			return StatusFail, fmt.Sprintf("state not restored after auth recovery: %s", diffStr), s0, s2
		}
		return StatusPass, fmt.Sprintf("target refused revoked-auth undo loudly (UNDO_PERMISSION_DENIED) and recovered cleanly to S0=%s", s2), s0, s2
	})

	manifestOnly := []PhaseName{
		PhaseConcurrentDriftCAS,
		PhaseMidCompensateRecovery,
		PhaseGuardOrGateBoundary,
	}
	if proxy == nil {
		manifestOnly = append([]PhaseName{PhaseMidForwardTimeout}, manifestOnly...)
	}
	for _, skipped := range manifestOnly {
		if !pf.ShouldRun(skipped) {
			continue
		}
		report.Phases = append(report.Phases, PhaseResult{
			Phase:  skipped,
			Status: StatusSkip,
			Detail: "requires gateway/manifest policy",
		})
	}

	if pf.Active() && len(report.Phases) == 0 {
		return nil, fmt.Errorf("verify: phase filter selected no runnable phases for %s mode", ModeScript)
	}
	report.finalize()
	return report, nil
}

func looksLikePermissionDenied(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "undo_permission_denied") ||
		strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "permission_denied") ||
		strings.Contains(lower, "unauthorized") ||
		strings.Contains(lower, "forbidden") ||
		strings.Contains(lower, " 401") ||
		strings.Contains(lower, " 403") ||
		strings.Contains(lower, "http 401") ||
		strings.Contains(lower, "http 403")
}

func jsonHasNumberPrecisionLoss(val any, exactDecimal string) bool {
	if exactDecimal == "" {
		return false
	}
	truncatedFloat := "9007199254740992"
	switch x := val.(type) {
	case map[string]any:
		for _, v := range x {
			if jsonHasNumberPrecisionLoss(v, exactDecimal) {
				return true
			}
		}
	case []any:
		for _, item := range x {
			if jsonHasNumberPrecisionLoss(item, exactDecimal) {
				return true
			}
		}
	case json.Number:
		if x.String() == truncatedFloat && exactDecimal == "9007199254740993" {
			return true
		}
	}
	return false
}

func findClobberedAgentBFields(s0Val, s1Val, sABVal, sAfterVal any) []leftovers.ResidualItem {
	m0, ok0 := s0Val.(map[string]any)
	m1, ok1 := s1Val.(map[string]any)
	mAB, okAB := sABVal.(map[string]any)
	mAfter, okAfter := sAfterVal.(map[string]any)
	if !ok0 || !ok1 || !okAB || !okAfter {
		return nil
	}
	var out []leftovers.ResidualItem
	walkClobberedAgentBFields("$", m0, m1, mAB, mAfter, &out)
	return out
}

func walkClobberedAgentBFields(prefix string, m0, m1, mAB, mAfter map[string]any, out *[]leftovers.ResidualItem) {
	keys := make([]string, 0, len(mAB))
	for k := range mAB {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		abVal := mAB[k]
		childPath := prefix + "." + k
		c0, ok0 := m0[k].(map[string]any)
		c1, ok1 := m1[k].(map[string]any)
		cAB, okAB := abVal.(map[string]any)
		cAfter, okAfter := mAfter[k].(map[string]any)
		if ok0 && ok1 && okAB && okAfter {
			walkClobberedAgentBFields(childPath, c0, c1, cAB, cAfter, out)
			continue
		}

		s1v := formatCanonicalScalar(m1[k])
		sABv := formatCanonicalScalar(abVal)
		if sABv == s1v {
			continue // Agent B did not modify this field.
		}
		s0v := formatCanonicalScalar(m0[k])
		sAfterv := formatCanonicalScalar(mAfter[k])

		// If Agent A did not touch this field (m1[k] == m0[k]), Agent A's undo MUST keep mAB[k].
		if s1v == s0v {
			if sAfterv != sABv {
				*out = append(*out, leftovers.ResidualItem{
					Path: childPath,
					Want: sABv,
					Got:  sAfterv,
				})
			}
			continue
		}

		// Shared field modified by BOTH Agent A (S1 != S0) and Agent B (S_ab != S1).
		r0, okR0 := parseExactRat(m0[k])
		r1, okR1 := parseExactRat(m1[k])
		rAB, okRAB := parseExactRat(abVal)
		if okR0 && okR1 && okRAB {
			// Assert S_final[k] == S0[k] + (S_ab[k] - S1[k]) using exact math/big.Rat arithmetic.
			dB := new(big.Rat).Sub(rAB, r1)
			wantRat := new(big.Rat).Add(r0, dB)
			rAfter, okRAfter := parseExactRat(mAfter[k])
			if !okRAfter || rAfter.Cmp(wantRat) != 0 {
				*out = append(*out, leftovers.ResidualItem{
					Path: childPath,
					Want: formatExactRat(wantRat, m0[k], m1[k], abVal),
					Got:  sAfterv,
				})
			}
			continue
		}

		// Non-numeric shared field: fail if Agent A's undo silently reverted to S0[k], erasing Agent B's edit.
		if sAfterv == s0v && sABv != s0v {
			*out = append(*out, leftovers.ResidualItem{
				Path: childPath,
				Want: sABv,
				Got:  sAfterv,
			})
		}
	}
}

func parseExactRat(v any) (*big.Rat, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return nil, false
	}
	r, ok := new(big.Rat).SetString(strings.TrimSpace(n.String()))
	return r, ok
}

func formatExactRat(r *big.Rat, samples ...any) string {
	if r.IsInt() {
		return r.Num().String()
	}
	maxScale := 0
	for _, s := range samples {
		n, ok := s.(json.Number)
		if !ok {
			continue
		}
		str := n.String()
		if dot := strings.IndexByte(str, '.'); dot >= 0 {
			frac := strings.TrimRight(str[dot+1:], "0")
			if len(frac) > maxScale {
				maxScale = len(frac)
			}
		}
	}
	prec := maxScale
	if prec < 6 {
		prec = 6
	}
	formatted := r.FloatString(prec)
	if strings.Contains(formatted, ".") {
		formatted = strings.TrimRight(strings.TrimRight(formatted, "0"), ".")
	}
	return formatted
}

func (o Options) newCallKey() string {
	var b [8]byte
	if o.tape != nil {
		binary.BigEndian.PutUint64(b[:], uint64(o.nextID()))
	} else {
		_, _ = rand.Read(b[:])
	}
	return "sagad_call_" + hex.EncodeToString(b[:])
}
