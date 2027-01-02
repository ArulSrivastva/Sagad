package verify

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

// PlanOptions describes a verification request before any runtime is created.
type PlanOptions struct {
	Options
	SuitePath  string
	Runs       int
	ResetCmd   string
	ResetAfter bool
}

// ExecutionPlan intentionally stores no raw options, credentials or templates.
type ExecutionPlan struct {
	DryRun           bool         `json:"dry_run"`
	Mode             Mode         `json:"mode"`
	Runs             int          `json:"runs"`
	ResetBeforeTrial bool         `json:"reset_before_trial"`
	ResetAfter       bool         `json:"reset_after"`
	Targets          []PlanTarget `json:"targets"`
}

type PlanTarget struct {
	Driver     string      `json:"driver"`
	Operations []string    `json:"operations"`
	Phases     []PhaseName `json:"phases,omitempty"`
}

// BuildPlan reads local definitions only. In particular, it does not construct
// a runner, resolve environment references or open a ledger.
func BuildPlan(opts PlanOptions) (*ExecutionPlan, error) {
	pf, err := NewPhaseFilter(opts.FilterPhases, opts.SkipPhases)
	if err != nil {
		return nil, err
	}
	p := &ExecutionPlan{DryRun: true, Mode: opts.Mode, Runs: max(1, opts.Runs)}
	p.ResetBeforeTrial = p.Runs > 1 && opts.ResetCmd != ""
	p.ResetAfter = p.ResetBeforeTrial && opts.ResetAfter
	if opts.SuitePath != "" {
		suite, err := LoadSuite(opts.SuitePath)
		if err != nil {
			return nil, errors.New("verify: invalid or unreadable suite")
		}
		p.Mode = "suite"
		for i, e := range suite.Targets {
			o := Options{Mode: ModeManifest, ManifestPath: resolveSuitePath(filepath.Dir(opts.SuitePath), e.Manifest)}
			if e.MCPURL != "" {
				o = Options{Mode: ModeMCP, MCPURL: e.MCPURL, ActionTool: e.ActionTool, UndoTool: e.UndoTool, ProbeTool: e.ProbeTool}
			}
			target, err := planTarget(o, pf)
			if err != nil {
				return nil, fmt.Errorf("target %d: %w", i+1, err)
			}
			p.Targets = append(p.Targets, target)
		}
		return p, nil
	}
	if opts.Mode == ModeChain {
		if pf.Active() {
			return nil, errors.New("verify: phase selection is not supported in chain mode")
		}
		cfg, err := LoadChain(opts.ChainPath)
		if err != nil {
			return nil, errors.New("verify: invalid or unreadable chain")
		}
		for i, step := range cfg.Steps {
			target, err := manifestPlan(resolveSuitePath(filepath.Dir(opts.ChainPath), step.Manifest))
			if err != nil {
				return nil, fmt.Errorf("step %d: %w", i+1, err)
			}
			// A trial picks its order and fault from its seed, so the fixed
			// rows of the file order do not run.
			if opts.ChainTrials == 0 && i+1 < len(cfg.Steps) {
				for _, fault := range []string{faultCrash, faultTimeout, faultDrift} {
					target.Phases = append(target.Phases, PhaseName(fmt.Sprintf("CHAIN_%s_%d_%d", fault, i+1, i+2)))
				}
			}
			p.Targets = append(p.Targets, target)
		}
		for i := range opts.ChainTrials {
			last := &p.Targets[len(p.Targets)-1]
			last.Phases = append(last.Phases, PhaseName(fmt.Sprintf("CHAIN_SEED_%d", opts.Seed+int64(i))))
		}
		return p, nil
	}
	target, err := planTarget(opts.Options, pf)
	if err != nil {
		return nil, err
	}
	p.Targets = []PlanTarget{target}
	return p, nil
}

func manifestPlan(path string) (PlanTarget, error) {
	m, errs := ocs.ValidateFile(path)
	if len(errs) != 0 || m == nil {
		return PlanTarget{}, errors.New("verify: invalid or unreadable manifest")
	}
	t := PlanTarget{Driver: string(m.Spec.Driver)}
	add := func(role string, op *ocs.Operation) {
		if op == nil {
			return
		}
		if op.URL != "" {
			role += " URL=[redacted]"
		}
		if len(op.Headers) > 0 {
			role += fmt.Sprintf(" headers=[redacted] (%d)", len(op.Headers))
		}
		t.Operations = append(t.Operations, role)
	}
	late := m.Spec.Preflight != nil && ocs.PreflightNeedsForwardOutput(m.Spec.Preflight)
	if !late {
		add("preflight / baseline probe", m.Spec.Preflight)
	}
	if m.Spec.Reversibility == ocs.ReversibilityIrreversible || (m.Spec.GatePolicy != nil && m.Spec.GatePolicy.RequireApproval) {
		t.Operations = append(t.Operations, "approval gate before forward")
	}
	add("forward", m.Spec.Forward)
	if m.Spec.Preflight != nil {
		t.Operations = append(t.Operations, "post-forward preflight probe")
	}
	if m.Spec.UndoPreflight != nil {
		t.Operations = append(t.Operations, "undo preflight")
	}
	add("compensate", m.Spec.Compensate)
	if m.Spec.Preflight != nil && m.Spec.Compensate != nil {
		t.Operations = append(t.Operations, "post-compensation probe")
	}
	return t, nil
}

func planTarget(o Options, pf *PhaseFilter) (PlanTarget, error) {
	var t PlanTarget
	phases := []PhaseName{PhaseHappyPathRoundtrip}
	switch o.Mode {
	case ModeScript:
		if o.ProbeCmd == "" || o.ActCmd == "" || o.UndoCmd == "" {
			return t, errors.New("verify: script mode requires --probe, --act and --undo")
		}
		t.Driver = "script"
		t.Operations = []string{"preflight probe S0", "forward", "probe S1", "compensate", "probe S2"}
		if o.ControlProbeCmd != "" {
			t.Operations = append(t.Operations, "compare control probes C0 and C2")
		}
		if pf.ShouldRun(PhaseIdempotentUndoRepeat) {
			calls := o.RepeatUndo
			if calls == 0 {
				calls = 2 // Same default as repeatUndo.
			}
			t.Operations = append(t.Operations, fmt.Sprintf("undo retries=%d", calls-1))
		}
		phases = append(phases, PhaseIdempotentUndoRepeat, PhaseClientRetryDedup)
		if o.Torture {
			phases = append(phases, PhaseLateUndoReplay, PhaseOddInputsAndChains)
		}
		if o.ConcurrentActCmd != "" {
			phases = append(phases, PhaseConcurrentAgentSurvival)
		}
		if o.FaultProxyUpstream != "" {
			t.Operations = append(t.Operations, "fault proxy URL=[redacted]")
			phases = append(phases, PhaseMidForwardTimeout)
		}
		if o.Torture {
			phases = append(phases, PhaseMidflightPermissionRevoke)
		}
	case ModeMCP:
		if (o.MCPURL == "") == (o.MCPCmd == "") || o.ActionTool == "" || o.UndoTool == "" {
			return t, errors.New("verify: MCP requires one transport, --action-tool and --undo-tool")
		}
		t.Driver = "mcp"
		transport := "stdio command=[redacted]"
		if o.MCPURL != "" {
			transport = "HTTP URL=[redacted] headers=[redacted]"
		}
		t.Operations = []string{transport}
		if o.ProbeTool != "" {
			t.Operations = append(t.Operations, "preflight probe", "forward", "probe", "compensate", "probe")
		} else {
			t.Operations = append(t.Operations, "forward", "compensate", "no probe configured")
		}
	case ModeManifest:
		var err error
		t, err = manifestPlan(o.ManifestPath)
		if err != nil {
			return t, err
		}
		phases = append(phases, PhaseClientRetryDedup, PhaseMidForwardTimeout, PhaseConcurrentDriftCAS, PhaseMidCompensateRecovery, PhaseGuardOrGateBoundary)
		if o.Torture {
			phases = append(phases, PhaseMidflightPermissionRevoke)
		}
		if o.DriftHook != "" {
			t.Operations = append(t.Operations, "drift hook configured")
		}
		if o.GuardSetupHook != "" {
			t.Operations = append(t.Operations, "guard setup hook configured")
		}
	default:
		return t, errors.New("verify: missing verification mode")
	}
	for _, phase := range phases {
		if pf.ShouldRun(phase) {
			t.Phases = append(t.Phases, phase)
		}
	}
	if len(t.Phases) == 0 {
		return t, errors.New("verify: no planned phases match the selection")
	}
	return t, nil
}

func (p *ExecutionPlan) FormatJSON() ([]byte, error) { return json.MarshalIndent(p, "", "  ") }
func (p *ExecutionPlan) SummaryLine() string {
	return fmt.Sprintf("Dry run: %s, targets=%d, runs=%d, reset before trial=%t, reset after=%t", p.Mode, len(p.Targets), p.Runs, p.ResetBeforeTrial, p.ResetAfter)
}
func (p *ExecutionPlan) FormatText() string {
	var b strings.Builder
	fmt.Fprintln(&b, p.SummaryLine())
	fmt.Fprintln(&b, "Static plan only. Faults depend on runtime conditions. No operations executed.")
	for i, t := range p.Targets {
		fmt.Fprintf(&b, "%d. %s: %s\n", i+1, t.Driver, strings.Join(t.Operations, " -> "))
		for _, phase := range t.Phases {
			fmt.Fprintf(&b, "   %s\n", phase)
		}
	}
	return b.String()
}
