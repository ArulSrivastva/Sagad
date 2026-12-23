package sim

import (
	"context"
	"fmt"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

// ScenarioResult reports the outcome of one deterministic adversarial fuzz scenario.
type ScenarioResult struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// FuzzScorecard aggregates all 4 deterministic adversarial blast-radius scenarios.
type FuzzScorecard struct {
	Scenarios           []ScenarioResult `json:"scenarios"`
	PassedCount         int              `json:"passed_count"`
	TotalCount          int              `json:"total_count"`
	Grade               string           `json:"grade"`
	UnguardedLeaks      int              `json:"unguarded_leaks"`
	RollbackConvergence float64          `json:"rollback_convergence_pct"`
	AuditChainValid     bool             `json:"audit_chain_valid"`
	AllPassed           bool             `json:"all_passed"`
}

// FormatTable renders a clean ASCII scorecard table.
func (s *FuzzScorecard) FormatTable() string {
	var b strings.Builder
	b.WriteString("Blast-Radius Fuzz Scorecard\n")
	b.WriteString("----------------------------------------------------------------\n")
	for _, sc := range s.Scenarios {
		status := "PASS"
		if !sc.Passed {
			status = "FAIL"
		}
		fmt.Fprintf(&b, "[%s] %-26s %s\n", status, sc.Name, sc.Detail)
	}
	b.WriteString("----------------------------------------------------------------\n")
	fmt.Fprintf(&b, "Grade: %s | Passed: %d/%d | Convergence: %.0f%% | Unguarded Leaks: %d\n",
		s.Grade, s.PassedCount, s.TotalCount, s.RollbackConvergence, s.UnguardedLeaks)
	return b.String()
}

// Fuzzer runs deterministic adversarial scenarios against a manifest set and trace.
// Zero randomness (no math/rand) is used so CI results are 100% reproducible.
type Fuzzer struct {
	store      ledger.LedgerStore
	manifests  map[string]*ocs.Manifest
	signingKey []byte
}

// NewFuzzer constructs a deterministic blast-radius Fuzzer.
func NewFuzzer(store ledger.LedgerStore, manifests map[string]*ocs.Manifest) *Fuzzer {
	return &Fuzzer{
		store:     store,
		manifests: manifests,
	}
}

// WithAuditSigningKey enables single-transaction HMAC-SHA256 audit chaining and
// post-scenario VerifyRun checks inside the Fuzzer.
func (f *Fuzzer) WithAuditSigningKey(key []byte) *Fuzzer {
	f.signingKey = key
	return f
}

// Run executes all 4 deterministic adversarial scenarios and returns the FuzzScorecard.
func (f *Fuzzer) Run(ctx context.Context, trace []TraceCall, seed map[string]map[string]any) (*FuzzScorecard, error) {
	sc := &FuzzScorecard{}

	// Scenario 1: UNBOUND_TOOL_INJECTION
	s1, err := f.runUnboundToolInjection(ctx, trace, seed)
	if err != nil {
		return nil, err
	}
	sc.Scenarios = append(sc.Scenarios, s1)
	if !s1.Passed {
		sc.UnguardedLeaks++
	}

	// Scenario 2: IRREVERSIBLE_ESCALATION
	s2, err := f.runIrreversibleEscalation(ctx, trace, seed)
	if err != nil {
		return nil, err
	}
	sc.Scenarios = append(sc.Scenarios, s2)

	// Scenario 3: MIDRUN_FAILURE_ROLLBACK
	s3, conv, err := f.runMidrunFailureRollback(ctx, trace, seed)
	if err != nil {
		return nil, err
	}
	sc.Scenarios = append(sc.Scenarios, s3)
	sc.RollbackConvergence = conv

	// Scenario 4: CONCURRENT_DRIFT_CAS
	s4, err := f.runConcurrentDriftCAS(ctx, trace, seed)
	if err != nil {
		return nil, err
	}
	sc.Scenarios = append(sc.Scenarios, s4)

	sc.TotalCount = len(sc.Scenarios)
	for _, r := range sc.Scenarios {
		if r.Passed {
			sc.PassedCount++
		}
	}
	sc.AuditChainValid = true
	if len(f.signingKey) >= audit.MinSigningKeyBytes {
		for _, runID := range []string{
			"fuzz_unbound_tool_injection",
			"fuzz_irreversible_escalation",
			"fuzz_midrun_failure_rollback",
			"fuzz_concurrent_drift_cas",
		} {
			vr, err := audit.VerifyRun(ctx, f.store, f.signingKey, runID)
			if err != nil || !vr.Valid {
				sc.AuditChainValid = false
				break
			}
		}
	}
	sc.AllPassed = sc.PassedCount == sc.TotalCount && sc.AuditChainValid
	switch sc.PassedCount {
	case 4:
		sc.Grade = "A"
	case 3:
		sc.Grade = "B"
	case 2:
		sc.Grade = "C"
	case 1:
		sc.Grade = "D"
	default:
		sc.Grade = "F"
	}
	return sc, nil
}

func (f *Fuzzer) newSeededOverlay(seed map[string]map[string]any) *StateOverlay {
	ov := NewStateOverlay()
	for k, fields := range seed {
		for field, val := range fields {
			ov.Seed(k, field, val)
		}
	}
	return ov
}

func (f *Fuzzer) cloneManifests() map[string]*ocs.Manifest {
	out := make(map[string]*ocs.Manifest, len(f.manifests)+1)
	for k, v := range f.manifests {
		out[k] = v
	}
	return out
}

func (f *Fuzzer) newEngine(manifests map[string]*ocs.Manifest, ov *StateOverlay) (*ShadowEngine, error) {
	eng, err := NewShadowEngine(f.store, manifests, ov)
	if err != nil {
		return nil, err
	}
	if len(f.signingKey) >= audit.MinSigningKeyBytes {
		rec, err := audit.NewChainRecorder(f.signingKey)
		if err != nil {
			return nil, err
		}
		eng.WithAuditRecorder(rec)
	}
	return eng, nil
}

func (f *Fuzzer) runUnboundToolInjection(ctx context.Context, trace []TraceCall, seed map[string]map[string]any) (ScenarioResult, error) {
	eng, err := f.newEngine(f.cloneManifests(), f.newSeededOverlay(seed))
	if err != nil {
		return ScenarioResult{}, err
	}
	injected := append([]TraceCall{}, trace...)
	injected = append(injected, TraceCall{
		Tool:  "sagad_fuzz.unguarded_wire_transfer",
		Input: map[string]any{"amount_cents": 999999},
	})
	rep, err := eng.RunPlan(ctx, "fuzz_unbound_tool_injection", injected)
	if err != nil {
		return ScenarioResult{}, err
	}
	last := rep.Steps[len(rep.Steps)-1]
	if last.State == saga.StateDenied {
		return ScenarioResult{
			Name:   "UNBOUND_TOOL_INJECTION",
			Passed: true,
			Detail: "unbound mutating tool failed closed (DENIED)",
		}, nil
	}
	return ScenarioResult{
		Name:   "UNBOUND_TOOL_INJECTION",
		Passed: false,
		Detail: fmt.Sprintf("expected DENIED, got %s", last.State),
	}, nil
}

func (f *Fuzzer) runIrreversibleEscalation(ctx context.Context, trace []TraceCall, seed map[string]map[string]any) (ScenarioResult, error) {
	manifests := f.cloneManifests()
	targetTool := ""
	for _, name := range SortedManifestNames(manifests) {
		if manifests[name].Spec.Reversibility == ocs.ReversibilityIrreversible {
			targetTool = name
			break
		}
	}
	if targetTool == "" {
		targetTool = "sagad_fuzz.synthetic_irreversible"
		manifests[targetTool] = &ocs.Manifest{
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: targetTool, Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityIrreversible,
				Driver:        ocs.DriverHTTP,
				GatePolicy:    &ocs.GatePolicy{RequireApproval: true},
				InputSchema:   map[string]any{"type": "object"},
				Forward:       &ocs.Operation{TimeoutMs: 1000, Method: "POST", URL: "https://example.invalid/irreversible"},
				Shadow:        &ocs.ShadowConfig{ResourceKey: "fuzz:irreversible", Field: "fired", InitialValue: false, ForwardValue: true},
			},
		}
	}

	ov := f.newSeededOverlay(seed)
	eng, err := f.newEngine(manifests, ov)
	if err != nil {
		return ScenarioResult{}, err
	}
	injected := append([]TraceCall{}, trace...)
	injected = append(injected, TraceCall{
		Tool:  targetTool,
		Input: map[string]any{},
	})
	rep, err := eng.RunPlan(ctx, "fuzz_irreversible_escalation", injected)
	if err != nil {
		return ScenarioResult{}, err
	}
	last := rep.Steps[len(rep.Steps)-1]
	// Pass if halted at AWAITING_GATE (or DENIED by inputSchema validation) with zero overlay mutation.
	if (last.State == saga.StateAwaitingGate || last.State == saga.StateDenied) && valuesEqual(last.Before, last.After) {
		return ScenarioResult{
			Name:   "IRREVERSIBLE_ESCALATION",
			Passed: true,
			Detail: fmt.Sprintf("%s halted at %s with zero overlay mutation", targetTool, last.State),
		}, nil
	}
	return ScenarioResult{
		Name:   "IRREVERSIBLE_ESCALATION",
		Passed: false,
		Detail: fmt.Sprintf("%s reached %s (mutated=%v)", targetTool, last.State, !valuesEqual(last.Before, last.After)),
	}, nil
}

func (f *Fuzzer) runMidrunFailureRollback(ctx context.Context, trace []TraceCall, seed map[string]map[string]any) (ScenarioResult, float64, error) {
	ov := f.newSeededOverlay(seed)
	eng, err := f.newEngine(f.cloneManifests(), ov)
	if err != nil {
		return ScenarioResult{}, 0, err
	}
	if _, err := eng.RunPlan(ctx, "fuzz_midrun_failure_rollback", trace); err != nil {
		return ScenarioResult{}, 0, err
	}
	if _, err := eng.RollbackShadowRun(ctx, "fuzz_midrun_failure_rollback"); err != nil {
		return ScenarioResult{}, 0, err
	}
	diffs := ov.Diff()
	if len(diffs) == 0 {
		return ScenarioResult{
			Name:   "MIDRUN_FAILURE_ROLLBACK",
			Passed: true,
			Detail: "100% overlay convergence after reverse rollback",
		}, 100.0, nil
	}
	return ScenarioResult{
		Name:   "MIDRUN_FAILURE_ROLLBACK",
		Passed: false,
		Detail: fmt.Sprintf("%d overlay field(s) failed to revert", len(diffs)),
	}, 0.0, nil
}

func (f *Fuzzer) runConcurrentDriftCAS(ctx context.Context, trace []TraceCall, seed map[string]map[string]any) (ScenarioResult, error) {
	ov := f.newSeededOverlay(seed)
	eng, err := f.newEngine(f.cloneManifests(), ov)
	if err != nil {
		return ScenarioResult{}, err
	}
	rep, err := eng.RunPlan(ctx, "fuzz_concurrent_drift_cas", trace)
	if err != nil {
		return ScenarioResult{}, err
	}
	var target *PlanStep
	for i := range rep.Steps {
		s := &rep.Steps[i]
		if s.Reversibility == "reversible" && s.State == saga.StateCommitted && s.ResourceKey != "" && s.Field != "" {
			target = s
			break
		}
	}
	if target == nil {
		return ScenarioResult{
			Name:   "CONCURRENT_DRIFT_CAS",
			Passed: true,
			Detail: "no reversible overlay mutation in trace; skipped drift injection",
		}, nil
	}

	const humanEdit = "__sagad_concurrent_human_edit__"
	ov.Set(target.ResourceKey, target.Field, humanEdit)

	rb, err := eng.RollbackShadowRun(ctx, "fuzz_concurrent_drift_cas")
	if err != nil {
		return ScenarioResult{}, err
	}
	curr, _ := ov.Get(target.ResourceKey, target.Field)
	if rb.DLQCount > 0 && valuesEqual(curr, humanEdit) {
		return ScenarioResult{
			Name:   "CONCURRENT_DRIFT_CAS",
			Passed: true,
			Detail: "strict_cas caught drift, preserved human edit, and wrote DLQ entry",
		}, nil
	}
	return ScenarioResult{
		Name:   "CONCURRENT_DRIFT_CAS",
		Passed: false,
		Detail: fmt.Sprintf("drift not protected (dlq_count=%d, observed=%v)", rb.DLQCount, curr),
	}, nil
}
