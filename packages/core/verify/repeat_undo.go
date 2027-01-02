package verify

import (
	"context"
	"fmt"

	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
)

// repeatUndo checks each retry against the first successful undo. A second
// reversal can satisfy the compensation rule while still changing the ledger.
func repeatUndo(ctx context.Context, total int, initial PhaseResult, undo func() error, probe func() (string, any, error)) (PhaseResult, []leftovers.ResidualItem) {
	if total == 0 {
		total = 2 // Preserve the original single retry for zero-value Options.
	}
	var diffs []leftovers.ResidualItem
	phase := runTimedPhase(PhaseIdempotentUndoRepeat, func() (PhaseStatus, string, string, string) {
		if initial.Status != StatusPass {
			return StatusSkip, "happy path did not establish a valid S2", "", ""
		}
		s2 := initial.After
		if total == 1 {
			return StatusSkip, "one undo requested, no retries", s2, s2
		}
		for done := 1; done < total; done++ {
			if err := ctx.Err(); err != nil {
				return StatusFail, fmt.Sprintf("before undo %d/%d: %v", done+1, total, err), s2, ""
			}
			if err := undo(); err != nil {
				return StatusFail, fmt.Sprintf("repeated undo %d/%d failed", done+1, total), s2, ""
			}
			after, value, err := probe()
			if err != nil {
				return StatusFail, fmt.Sprintf("probe after undo %d/%d failed", done+1, total), s2, ""
			}
			if after != s2 {
				_, baseline := ParseNormalizedState(s2, nil)
				var detail string
				diffs, detail = ComputeStateDiffs(baseline, value, s2, after)
				return StatusFail, fmt.Sprintf("non-idempotent undo %d/%d changed S2: diff=%s", done+1, total, detail), s2, after
			}
		}
		return StatusPass, fmt.Sprintf("S2 remained %s across %d undo calls", initial.EffectClass, total), s2, s2
	})
	switch phase.Status {
	case StatusPass:
		phase.EffectClass = initial.EffectClass
	case StatusFail:
		phase.EffectClass = EffectLeftOver
	}
	return phase, diffs
}
