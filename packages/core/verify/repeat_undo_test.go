package verify

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRepeatUndo(t *testing.T) {
	const s2 = `{"balance":10,"refunds":1}`
	for _, tc := range []struct {
		name                                  string
		total, driftAt, undoErrAt, probeErrAt int
		failedFirst                           bool
		wantStatus                            PhaseStatus
		wantUndos, wantProbes                 int
		wantDetail                            string
	}{
		{name: "default repeats once", wantStatus: StatusPass, wantUndos: 1, wantProbes: 1},
		{name: "one disables retries", total: 1, wantStatus: StatusSkip},
		{name: "failed roundtrip", total: 5, failedFirst: true, wantStatus: StatusSkip},
		{name: "stable compensated state", total: 6, wantStatus: StatusPass, wantUndos: 5, wantProbes: 5},
		{name: "double refund even if balance still matches", total: 5, driftAt: 3, wantStatus: StatusFail, wantUndos: 2, wantProbes: 2, wantDetail: "3/5"},
		{name: "undo error", total: 6, undoErrAt: 4, wantStatus: StatusFail, wantUndos: 3, wantProbes: 2, wantDetail: "4/6"},
		{name: "probe error", total: 3, probeErrAt: 2, wantStatus: StatusFail, wantUndos: 1, wantProbes: 1, wantDetail: "2/3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			initial := PhaseResult{Status: StatusPass, EffectClass: EffectCompensated, Before: `{"balance":10,"refunds":0}`, After: s2}
			if tc.failedFirst {
				initial.Status = StatusFail
			}
			undos, probes := 0, 0
			undo := func() error {
				undos++
				if undos+1 == tc.undoErrAt {
					return errors.New("private target output")
				}
				return nil
			}
			probe := func() (string, any, error) {
				probes++
				if probes+1 == tc.probeErrAt {
					return "", nil, errors.New("private target output")
				}
				raw := s2
				if probes+1 == tc.driftAt {
					raw = `{"balance":10,"refunds":2}`
				}
				canonical, value := ParseNormalizedState(raw, nil)
				return canonical, value, nil
			}
			phase, diffs := repeatUndo(context.Background(), tc.total, initial, undo, probe)
			if strings.Contains(phase.Detail, "private target output") {
				t.Fatal("leaked target output")
			}
			if phase.Status != tc.wantStatus || phase.Phase != PhaseIdempotentUndoRepeat || !strings.Contains(phase.Detail, tc.wantDetail) {
				t.Fatalf("unexpected phase: %+v", phase)
			}
			if undos != tc.wantUndos || probes != tc.wantProbes {
				t.Fatalf("undo/probe calls = %d/%d, want %d/%d", undos, probes, tc.wantUndos, tc.wantProbes)
			}
			if phase.Status == StatusPass && (phase.Before != s2 || phase.After != s2 || phase.EffectClass != EffectCompensated) {
				t.Fatalf("lost compensated baseline: %+v", phase)
			}
			if tc.driftAt != 0 && (len(diffs) != 1 || phase.Before != s2 || phase.After == s2 || phase.EffectClass != EffectLeftOver) {
				t.Fatalf("missing double refund evidence: %+v, %+v", phase, diffs)
			}
		})
	}
}

func TestRepeatUndoCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	phase, _ := repeatUndo(ctx, 5, PhaseResult{Status: StatusPass, After: "0"}, func() error {
		t.Fatal("retried after cancellation")
		return nil
	}, nil)
	if phase.Status != StatusFail || !strings.Contains(phase.Detail, "2/5") {
		t.Fatalf("unexpected phase: %+v", phase)
	}
}
