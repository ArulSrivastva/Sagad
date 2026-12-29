package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

// The faults injected into every gap between two steps.
const (
	faultCrash   = "CRASH"
	faultTimeout = "TIMEOUT"
	faultDrift   = "DRIFT"
)

// rolledBack is the state in which a rollback has to leave an ordinary step.
var rolledBack = map[ocs.Reversibility]saga.StepState{
	ocs.ReversibilityReversible:    saga.StateCompensated,
	ocs.ReversibilityDelayedRecall: saga.StateCancelledInOutbox,
	ocs.ReversibilityReadOnly:      saga.StateCompensationSkipped,
}

// chainCase is one row of the report: one fault in one gap, on a ledger of its own.
type chainCase struct {
	*chain
	row    PhaseName
	runID  string
	runs   []*stepRun
	stores []ledger.LedgerStore
	exec   *gateway.Executor

	undoCalls []int                  // step_seq of every undo call, in order
	losing    *faultProxy            // drops the answer of the next forward
	lostCall  runner.TemplateContext // the forward whose answer got lost
}

// stepRun is what one case knows about one step.
type stepRun struct {
	*chainStep
	fwd        map[string]any // output of the forward, nil if it wrote nothing
	s0, s1, s2 string         // the target before the case, after the forward, after the rollback
	want       string         // what s2 has to be: s0, or a value from outside
	drifted    bool           // changed from outside
	unknown    bool           // its answer got lost
	state      saga.StepState // in the ledger after the rollback
	diffs      []leftovers.ResidualItem
}

func (c *chain) run(ctx context.Context) (*Report, error) {
	for k := 1; k < len(c.steps); k++ {
		for _, fault := range []string{faultCrash, faultTimeout, faultDrift} {
			row := PhaseName(fmt.Sprintf("CHAIN_%s_%d_%d", fault, k, k+1))
			result := runTimedPhase(row, func() (PhaseStatus, string, string, string) {
				if why := c.skip(fault, k); why != "" {
					return StatusSkip, why, "", ""
				}
				return c.runCase(ctx, row, fault, k)
			})
			result.Detail = strings.ReplaceAll(result.Detail, "\n", " ") // a joined error has several lines, a table row has one
			c.report.Phases = append(c.report.Phases, result)
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("verify: chain stopped in %s: %w", row, err)
			}
		}
	}
	c.report.finalize()
	return c.report, nil
}

// skip says why a fault cannot be injected after step k, "" if it can.
func (c *chain) skip(fault string, k int) string {
	last, next := c.steps[k-1], c.steps[k]
	switch {
	case fault == faultTimeout && next.gated():
		return fmt.Sprintf("%s waits for an approval and sends nothing", next)
	case fault == faultTimeout && !next.reversible():
		return fmt.Sprintf("%s is %s and sends no write before the rollback", next, next.manifest.Spec.Reversibility)
	case fault == faultTimeout && next.proxy == nil:
		return fmt.Sprintf("%s has no HTTP target URL for the fault proxy", next)
	case fault == faultDrift && !last.reversible():
		return fmt.Sprintf("%s is %s and leaves nothing to undo", last, last.manifest.Spec.Reversibility)
	case fault == faultDrift && last.DriftHook == "":
		return fmt.Sprintf("no driftHook for %s", last)
	}
	return ""
}

// runCase runs the first k steps, injects the fault, rolls back and compares every
// target with its state before the case.
func (c *chain) runCase(ctx context.Context, row PhaseName, fault string, k int) (PhaseStatus, string, string, string) {
	// The idempotency keys come from the run ID, and a target remembers those of the last run.
	runID := fmt.Sprintf("verify_%s_%d", strings.ToLower(string(row)), time.Now().UnixNano())
	cc := &chainCase{chain: c, row: row, runID: runID}
	c.cur = cc
	defer cc.close()

	steps := c.steps[:k]
	if fault == faultTimeout {
		steps = c.steps[:k+1]
	}
	for _, st := range steps {
		sr := &stepRun{chainStep: st}
		var err error
		if sr.s0, err = cc.probe(ctx, sr); err != nil {
			return StatusFail, fmt.Sprintf("baseline probe of %s failed: %v", sr, err), "", ""
		}
		sr.want = sr.s0
		cc.runs = append(cc.runs, sr)
	}
	before := cc.states(func(sr *stepRun) string { return sr.s0 })
	if err := cc.start(ctx); err != nil {
		return StatusFail, fmt.Sprintf("cannot start an executor: %v", err), before, ""
	}

	story, problem := cc.inject(ctx, fault, k)
	err := c.rollback(ctx, cc) // also after a problem, the next case needs clean targets
	if problem == "" && err != nil {
		problem = fmt.Sprintf("rollback failed: %v", err)
	}
	if problem != "" {
		return StatusFail, problem, before, ""
	}

	problems, ended := cc.checkOrder(), []string(nil)
	for i := len(cc.runs) - 1; i >= 0; i-- {
		sr := cc.runs[i]
		if problem := cc.judge(ctx, sr); problem != "" {
			problems = append(problems, problem)
			continue
		}
		ended = append(ended, fmt.Sprintf("%s %s", sr, sr.state))
	}
	after := cc.states(func(sr *stepRun) string { return sr.s2 })
	status, detail := StatusPass, story+": "+strings.Join(ended, ", ")
	if len(problems) > 0 {
		status, detail = StatusFail, strings.Join(problems, "; ")
		cc.addLeftovers()
	}
	if fault == faultTimeout {
		if err := cc.takeBack(ctx, cc.runs[k]); err != nil {
			detail += fmt.Sprintf(" (the lost write is still there: %v)", err)
		}
	}
	for _, sr := range cc.runs {
		if sr.s2 != sr.s0 {
			sr.leftBy = row
		}
	}
	return status, detail, before, after
}

// start boots an executor on the ledger file of this case, as a new sagad process would.
func (cc *chainCase) start(ctx context.Context) error {
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(cc.ledgerDir, string(cc.row)+".db"))
	if err != nil {
		return err
	}
	cc.stores = append(cc.stores, store)
	if err := store.MigrateUp(ctx); err != nil {
		return err
	}
	coord := saga.NewCoordinator(store, cc.recorder)
	cc.exec = gateway.NewExecutor(store, coord, cc.policy, cc.runner, gate.NewService(gate.Config{}, store, coord), cc.manifests)
	return nil
}

func (cc *chainCase) close() {
	for _, s := range cc.stores {
		_ = s.Close()
	}
}

// inject runs the steps before the gap and then the fault. It returns what happened, or
// the problem that keeps the case from proving anything.
func (cc *chainCase) inject(ctx context.Context, fault string, k int) (story, problem string) {
	for _, sr := range cc.runs[:k] {
		if problem := cc.forward(ctx, sr); problem != "" {
			return "", problem
		}
	}
	last := cc.runs[k-1]
	switch fault {
	case faultCrash:
		// The first executor is never used again. The second one knows the ledger file
		// and nothing else.
		if err := cc.start(ctx); err != nil {
			return "", fmt.Sprintf("cannot start a second executor: %v", err)
		}
		if err := cc.exec.ReapExpiredLeases(ctx); err != nil {
			return "", fmt.Sprintf("crash recovery failed: %v", err)
		}
		return fmt.Sprintf("process died after %s, a new one rolled back", last), ""
	case faultTimeout:
		next := cc.runs[k]
		return fmt.Sprintf("the answer of %s got lost", next), cc.loseAnswer(ctx, next)
	default:
		return fmt.Sprintf("%s was changed from outside", last), cc.drift(ctx, last)
	}
}

func (cc *chainCase) call(sr *stepRun) gateway.CallRequest {
	return gateway.CallRequest{RunID: cc.runID, AgentID: "verifier", ToolName: sr.manifest.Metadata.Name, Input: sr.Input}
}

func (cc *chainCase) forward(ctx context.Context, sr *stepRun) (problem string) {
	res, err := cc.exec.ExecuteToolCall(ctx, cc.call(sr))
	if err != nil {
		return fmt.Sprintf("forward of %s failed: %v", sr, err)
	}
	if !sr.reversible() {
		return "" // held in the outbox, or read only
	}
	sr.fwd = res.Extracted
	return cc.checkWrite(ctx, sr)
}

// loseAnswer runs the step after the gap. It writes, but its answer never arrives.
func (cc *chainCase) loseAnswer(ctx context.Context, sr *stepRun) (problem string) {
	cc.losing = sr.proxy
	_, err := cc.exec.ExecuteToolCall(ctx, cc.call(sr))
	cc.losing = nil
	lost := sr.proxy.lost.Swap(nil)
	switch {
	case lost == nil:
		return fmt.Sprintf("%s sent no write whose answer could get lost: %v", sr, err)
	case lost.status >= 400:
		return fmt.Sprintf("%s was refused with HTTP %d, so no write got lost", sr, lost.status)
	}
	sr.unknown = true
	sr.fwd = lost.output(sr.manifest.Spec.Forward)
	return cc.checkWrite(ctx, sr)
}

// drift lets somebody else change the target of the step before the gap.
func (cc *chainCase) drift(ctx context.Context, sr *stepRun) (problem string) {
	if err := runDriftHook(ctx, sr.DriftHook); err != nil {
		return fmt.Sprintf("driftHook of %s failed: %v", sr, err)
	}
	var err error
	if sr.want, err = cc.probe(ctx, sr); err != nil {
		return fmt.Sprintf("probe after the driftHook of %s failed: %v", sr, err)
	}
	if sr.want == sr.s1 {
		return fmt.Sprintf("driftHook of %s did not change its target: %s", sr, sr.want)
	}
	sr.drifted = true
	return ""
}

// checkWrite makes sure that a forward changed its target: to undo nothing would look
// like a perfect rollback.
func (cc *chainCase) checkWrite(ctx context.Context, sr *stepRun) (problem string) {
	var err error
	if sr.s1, err = cc.probe(ctx, sr); err != nil {
		return fmt.Sprintf("probe after the forward of %s failed: %v", sr, err)
	}
	if sr.s1 != sr.s0 {
		return ""
	}
	problem = fmt.Sprintf("forward of %s did not change its target: %s", sr, sr.s1)
	if sr.leftBy != "" {
		problem += fmt.Sprintf(" (left behind by %s)", sr.leftBy)
	}
	return problem
}

// probe reads a target the way the single tool phases do. A step that wrote nothing is
// probed as before its forward.
func (cc *chainCase) probe(ctx context.Context, sr *stepRun) (string, error) {
	if sr.manifest.Spec.Preflight == nil {
		return "null", nil
	}
	raw, err := probeTarget(ctx, cc.runner, sr.manifest, sr.Input, cc.runID, sr.seq, sr.fwd, sr.fwd == nil)
	state, _ := ParseNormalizedState(raw, sr.IgnoreFields)
	return state, err
}

// checkOrder finds steps that were undone before a later one.
func (cc *chainCase) checkOrder() (problems []string) {
	for i := 1; i < len(cc.undoCalls); i++ {
		if a, b := cc.undoCalls[i-1], cc.undoCalls[i]; a < b {
			problems = append(problems, fmt.Sprintf("wrong order: %s was undone before %s", cc.steps[a-1], cc.steps[b-1]))
		}
	}
	return problems
}

// judge compares the ledger and the target of one step with what the rollback should
// have left.
func (cc *chainCase) judge(ctx context.Context, sr *stepRun) (problem string) {
	reason, err := cc.readState(ctx, sr)
	if err == nil {
		sr.s2, err = cc.probe(ctx, sr)
	}
	if err != nil {
		return fmt.Sprintf("cannot tell how %s ended: %v", sr, err)
	}
	want := rolledBack[sr.manifest.Spec.Reversibility]
	switch {
	case sr.drifted:
		want = saga.StateCompensationFailedDLQ
	case sr.unknown && sr.state == saga.StateCompensationFailedDLQ:
		return "" // nobody can find out what happened, so an operator has to look
	case sr.unknown && sr.state == saga.StateFailed:
		want = sr.state // found out that nothing was written, which has to be true
	}
	var diff string
	sr.diffs, diff = sr.compare()
	if sr.state == want && diff == "" {
		return ""
	}
	problem = fmt.Sprintf("%s is %s%s", sr, sr.state, reason)
	if sr.state != want {
		problem += fmt.Sprintf(", want %s", want)
	}
	switch {
	case diff != "" && sr.drifted:
		problem += ", its target did not keep the value from outside: " + diff
	case diff != "":
		problem += ", its target is not back at the baseline: " + diff
	}
	return problem
}

// readState reads how a step ended in the ledger and, for the DLQ, the reason.
func (cc *chainCase) readState(ctx context.Context, sr *stepRun) (reason string, err error) {
	err = cc.stores[len(cc.stores)-1].WithTx(ctx, func(tx ledger.Tx) error {
		step, err := tx.GetStep(ctx, cc.runID, sr.seq)
		if err != nil {
			return err
		}
		sr.state = saga.StepState(step.State)
		if entry, err := tx.GetDLQEntry(ctx, fmt.Sprintf("%s:%d:dlq", cc.runID, sr.seq)); err == nil {
			reason = fmt.Sprintf(" (%s: %s)", entry.Reason, entry.ErrorDetail)
		}
		return nil
	})
	return reason, err
}

// compare applies the rules of the single tool phases to the state after the rollback.
func (sr *stepRun) compare() ([]leftovers.ResidualItem, string) {
	if sr.s2 == sr.want {
		return nil, ""
	}
	_, want := ParseNormalizedState(sr.want, nil)
	_, got := ParseNormalizedState(sr.s2, nil)
	if rule := sr.manifest.Spec.CompensationAssert; rule != "" && !sr.drifted {
		if ok, _, err := evalCompensationRule(rule, want, got); err == nil && ok {
			return nil, ""
		}
	}
	return ComputeStateDiffs(want, got, sr.want, sr.s2)
}

// addLeftovers adds the targets of a failed row to the Leftovers Report.
func (cc *chainCase) addLeftovers() {
	var diffs []leftovers.ResidualItem
	var undone []string
	for _, sr := range cc.runs {
		if len(sr.diffs) == 0 && sr.state == saga.StateCompensated {
			undone = append(undone, fmt.Sprintf("%s %s", cc.row, sr))
		}
		for _, d := range sr.diffs {
			d.Path = fmt.Sprintf("%s %s%s", cc.row, sr.Name, strings.TrimPrefix(d.Path, "$"))
			diffs = append(diffs, d)
		}
	}
	if len(diffs) == 0 {
		return
	}
	if cc.report.Leftovers == nil {
		cc.report.Leftovers = &leftovers.Report{Target: cc.report.ToolName, ReasonCode: "CHAIN_ROLLBACK_LEAK"}
	}
	cc.report.Leftovers.ResidualDiffs = append(cc.report.Leftovers.ResidualDiffs, diffs...)
	cc.report.Leftovers.Undone = append(cc.report.Leftovers.Undone, undone...)
}

// takeBack undoes a lost write that the rollback had to leave alone. The proxy has kept
// the answer, so the verifier can, and the next case finds a clean target.
func (cc *chainCase) takeBack(ctx context.Context, sr *stepRun) (err error) {
	if sr.s2 == sr.s0 {
		return nil
	}
	cc.lostCall.Forward = sr.fwd
	if _, err = cc.runner.RunCompensate(ctx, sr.manifest, cc.lostCall); err == nil {
		sr.s2, err = cc.probe(ctx, sr)
	}
	return err
}

// output extracts from a lost answer what the HTTP driver would have extracted.
func (a *lostAnswer) output(op *ocs.Operation) map[string]any {
	body := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(a.body))
	dec.UseNumber()
	if err := dec.Decode(&body); err != nil || len(op.Extract) == 0 {
		return body
	}
	out := map[string]any{}
	for key, path := range op.Extract {
		if v, err := runner.ExtractDotPath(body, path); err == nil {
			out[key] = v
		}
	}
	return out
}

// states lists one probe of every step as a JSON object with the step names as keys.
func (cc *chainCase) states(pick func(*stepRun) string) string {
	all := map[string]json.RawMessage{}
	for _, sr := range cc.runs {
		if state := pick(sr); state != "" {
			all[sr.Name] = json.RawMessage(state)
		}
	}
	raw, _ := json.Marshal(all)
	return string(raw)
}
