package sim

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"text/template"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// PlanStep captures the simulated outcome of a single trace call.
type PlanStep struct {
	StepSeq       int            `json:"step_seq"`
	Tool          string         `json:"tool"`
	Reversibility string         `json:"reversibility"`
	State         saga.StepState `json:"state"`
	ResourceKey   string         `json:"resource_key,omitempty"`
	Field         string         `json:"field,omitempty"`
	Before        any            `json:"before,omitempty"`
	After         any            `json:"after,omitempty"`
	Reason        string         `json:"reason,omitempty"`
	UnguardedLeak bool           `json:"unguarded_leak,omitempty"`
}

// PlanReport summarizes a complete shadow simulation run.
type PlanReport struct {
	RunID          string             `json:"run_id"`
	Mode           string             `json:"mode"`
	StateSource    string             `json:"state_source"`
	Steps          []PlanStep         `json:"steps"`
	OverlayDiff    []OverlayDiffEntry `json:"overlay_diff,omitempty"`
	UnguardedLeaks int                `json:"unguarded_leaks"`
}

// FormatDiff renders a Terraform-style unified shadow diff.
func (r *PlanReport) FormatDiff() string {
	var b strings.Builder
	source := r.StateSource
	if source == "" {
		source = "synthetic"
	}
	fmt.Fprintf(&b, "Shadow Plan: %s (mode=%s, state_source=%s)\n", r.RunID, r.Mode, source)
	if source != "live_preflight" {
		b.WriteString("NOTE: [SYNTHETIC] No live target was queried; initial before-states are derived from YAML initialValue/seed.\n")
	}
	for _, s := range r.Steps {
		symbol := "~"
		switch s.State {
		case saga.StateDenied:
			symbol = "x"
		case saga.StateAwaitingGate:
			symbol = "!"
		case saga.StateOutboxHeld:
			symbol = "?"
		}
		fmt.Fprintf(&b, "  %s [step %02d] %-34s %-16s %s", symbol, s.StepSeq, s.Tool, s.State, s.Reversibility)
		if s.ResourceKey != "" && s.Field != "" {
			if source != "live_preflight" {
				fmt.Fprintf(&b, " (%s.%s: [SYNTHETIC] %v -> %v)", s.ResourceKey, s.Field, s.Before, s.After)
			} else {
				fmt.Fprintf(&b, " (%s.%s: %v -> %v)", s.ResourceKey, s.Field, s.Before, s.After)
			}
		}
		if s.Reason != "" {
			fmt.Fprintf(&b, " [%s]", s.Reason)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "Summary: %d step(s), %d overlay change(s), %d unguarded leak(s)\n",
		len(r.Steps), len(r.OverlayDiff), r.UnguardedLeaks)
	return b.String()
}

// RollbackStepOutcome records the result of unwinding one step in a shadow run.
type RollbackStepOutcome struct {
	StepSeq int            `json:"step_seq"`
	Tool    string         `json:"tool"`
	State   saga.StepState `json:"state"`
	Detail  string         `json:"detail"`
}

// RollbackReport summarizes a shadow rollback execution.
type RollbackReport struct {
	RunID    string                `json:"run_id"`
	Outcomes []RollbackStepOutcome `json:"outcomes"`
	DLQCount int                   `json:"dlq_count"`
}

type shadowMeta struct {
	ResourceKey  string `json:"resource_key,omitempty"`
	Field        string `json:"field,omitempty"`
	PreFlight    any    `json:"pre_flight,omitempty"`
	ForwardValue any    `json:"forward_value,omitempty"`
}

// ShadowEngine executes agent traces deterministically against an in-memory
// StateOverlay while persisting real shadow runs, steps, snapshots, outbox rows,
// and DLQ entries inside run-ledger.
type ShadowEngine struct {
	store       ledger.LedgerStore
	coord       *saga.Coordinator
	policyEng   *policy.Engine
	manifests   map[string]*ocs.Manifest
	schemas     map[string]*jsonschema.Schema
	overlay     *StateOverlay
	stateSource string
	nowFn       func() time.Time
}

// WithStateSource sets the reported state source ("synthetic" or "live_preflight").
func (e *ShadowEngine) WithStateSource(source string) *ShadowEngine {
	if source != "" {
		e.stateSource = source
	}
	return e
}

// SeedFromLivePreflight executes only read-only preflight queries via compRunner
// against live targets to seed the StateOverlay before simulation. It never calls
// forward or compensate operations.
func (e *ShadowEngine) SeedFromLivePreflight(ctx context.Context, compRunner *runner.Runner, trace []TraceCall) error {
	if compRunner == nil {
		return fmt.Errorf("sim: live preflight requires non-nil runner")
	}
	for i, call := range trace {
		m, ok := e.manifests[call.Tool]
		if !ok || m.Spec.Preflight == nil {
			continue
		}
		tc := runner.TemplateContext{
			Input: call.Input,
			Tx:    runner.TxMeta{RunID: "shadow_preflight", StepID: fmt.Sprintf("shadow_preflight:%d", i+1), StepSeq: i + 1},
		}
		res, err := compRunner.RunPreflight(ctx, m, tc)
		if err != nil {
			return fmt.Errorf("sim: live preflight for %s (step %d) failed: %w", call.Tool, i+1, err)
		}
		if m.Spec.Shadow != nil && m.Spec.Shadow.ResourceKey != "" {
			rKey, err := runner.RenderTemplate(m.Spec.Shadow.ResourceKey, tc)
			if err != nil {
				rKey = m.Spec.Shadow.ResourceKey
			}
			for k, v := range res.Extracted {
				e.overlay.Seed(rKey, k, v)
				if m.Spec.Shadow.Field != "" && len(res.Extracted) == 1 {
					e.overlay.Seed(rKey, m.Spec.Shadow.Field, v)
				}
			}
		} else {
			for k, v := range res.Extracted {
				e.overlay.Seed(call.Tool, k, v)
			}
		}
	}
	e.stateSource = "live_preflight"
	return nil
}

// WithAuditRecorder attaches an audit recorder (e.g., audit.ChainRecorder) to the
// underlying saga.Coordinator so every transition chains atomically in run-ledger.
func (e *ShadowEngine) WithAuditRecorder(rec saga.AuditRecorder) *ShadowEngine {
	e.coord = saga.NewCoordinator(e.store, rec)
	return e
}

// WithPolicyEngine attaches a custom deterministic policy.Engine to the ShadowEngine.
func (e *ShadowEngine) WithPolicyEngine(pe *policy.Engine) *ShadowEngine {
	if pe != nil {
		e.policyEng = pe
	}
	return e
}

// NewShadowEngine constructs a ShadowEngine over the given store, manifests, and overlay.
func NewShadowEngine(store ledger.LedgerStore, manifests map[string]*ocs.Manifest, overlay *StateOverlay) (*ShadowEngine, error) {
	if overlay == nil {
		overlay = NewStateOverlay()
	}
	pe, err := policy.NewEngine(policy.DefaultFailClosedPolicy(), manifests)
	if err != nil {
		return nil, fmt.Errorf("sim: init default policy engine: %w", err)
	}
	compiled := make(map[string]*jsonschema.Schema, len(manifests))
	for name, m := range manifests {
		if m.Spec.InputSchema == nil {
			continue
		}
		s, err := compileInputSchema(name, m.Spec.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("sim: compile inputSchema for %s: %w", name, err)
		}
		compiled[name] = s
	}
	return &ShadowEngine{
		store:     store,
		coord:     saga.NewCoordinator(store, nil),
		policyEng: pe,
		manifests: manifests,
		schemas:   compiled,
		overlay:   overlay,
		nowFn:     func() time.Time { return time.Now().UTC() },
	}, nil
}

// LoadManifestDir loads and validates all .yaml/.yml manifests in a directory tree.
func LoadManifestDir(dir string) (map[string]*ocs.Manifest, error) {
	out := make(map[string]*ocs.Manifest)
	err := filepath.WalkDir(filepath.Clean(dir), func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		m, errs := ocs.ValidateFile(path)
		if len(errs) > 0 {
			return fmt.Errorf("sim: invalid manifest %s: %s", path, errs[0].Error())
		}
		out[m.Metadata.Name] = m
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RunPlan executes a trace inside a real mode="shadow" run and returns the PlanReport.
func (e *ShadowEngine) RunPlan(ctx context.Context, runID string, trace []TraceCall) (*PlanReport, error) {
	if err := e.coord.StartRunWithMode(ctx, runID, "shadow", "v1alpha1", "auto_rollback"); err != nil {
		return nil, fmt.Errorf("sim: start shadow run: %w", err)
	}

	stateSource := e.stateSource
	if stateSource == "" {
		stateSource = "synthetic"
	}
	report := &PlanReport{
		RunID:       runID,
		Mode:        "shadow",
		StateSource: stateSource,
	}

	for i, call := range trace {
		seq := i + 1
		inputBytes, err := json.Marshal(call.Input)
		if err != nil {
			return nil, fmt.Errorf("sim: marshal input step %d: %w", seq, err)
		}

		dec := e.policyEng.Evaluate(policy.EvalRequest{
			ToolName: call.Tool,
			Mode:     "shadow",
			Input:    call.Input,
		})
		if dec.Action == policy.ActionDeny {
			rev := dec.Reversibility
			if rev == "" {
				rev = "unknown"
			}
			if _, err := e.coord.RegisterStep(ctx, runID, seq, call.Tool, rev, inputBytes); err != nil {
				return nil, err
			}
			if err := e.coord.TransitionStep(ctx, runID, seq, saga.StateDenied, nil); err != nil {
				return nil, err
			}
			reason := dec.RuleID
			if dec.Reason != "" {
				reason = dec.RuleID + ": " + dec.Reason
			}
			report.Steps = append(report.Steps, PlanStep{
				StepSeq:       seq,
				Tool:          call.Tool,
				Reversibility: rev,
				State:         saga.StateDenied,
				Reason:        reason,
			})
			continue
		}

		manifest := dec.Manifest
		rev := dec.Reversibility
		if _, err := e.coord.RegisterStep(ctx, runID, seq, call.Tool, rev, inputBytes); err != nil {
			return nil, err
		}

		// Resolve shadow resource key and pre-flight snapshot.
		var meta shadowMeta
		if manifest.Spec.Shadow != nil {
			rk, err := renderSafeTemplate(manifest.Spec.Shadow.ResourceKey, map[string]any{"input": call.Input})
			if err != nil {
				// Irreversible/gated calls never mutate the overlay; tolerate missing optional fuzz keys.
				if manifest.Spec.Reversibility != ocs.ReversibilityIrreversible {
					return nil, fmt.Errorf("sim: render shadow resourceKey for %s: %w", call.Tool, err)
				}
			} else {
				meta.ResourceKey = rk
				meta.Field = manifest.Spec.Shadow.Field
				if val, exists := e.overlay.Get(rk, meta.Field); exists {
					meta.PreFlight = val
				} else {
					meta.PreFlight = manifest.Spec.Shadow.InitialValue
					e.overlay.Seed(rk, meta.Field, meta.PreFlight)
				}
			}
		}

		snapPayload, _ := json.Marshal(meta)
		now := e.nowFn()
		if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
			return tx.SavePreSnapshot(ctx, &ledger.PreSnapshot{
				ID:          fmt.Sprintf("%s:%d:snap", runID, seq),
				RunID:       runID,
				StepSeq:     seq,
				PayloadJSON: snapPayload,
				CapturedAt:  now,
			})
		}); err != nil {
			return nil, err
		}

		// Route by policy decision (policy engine already enforces non-downgrade invariants).
		switch dec.Action {
		case policy.ActionGateApproval:
			if err := e.coord.TransitionStep(ctx, runID, seq, saga.StateAwaitingGate, nil); err != nil {
				return nil, err
			}
			report.Steps = append(report.Steps, PlanStep{
				StepSeq:       seq,
				Tool:          call.Tool,
				Reversibility: rev,
				State:         saga.StateAwaitingGate,
				ResourceKey:   meta.ResourceKey,
				Field:         meta.Field,
				Before:        meta.PreFlight,
				After:         meta.PreFlight,
				Reason:        "commit_gate_required",
			})

		case policy.ActionDelayOutbox:
			if err := e.coord.TransitionStep(ctx, runID, seq, saga.StateOutboxHeld, nil); err != nil {
				return nil, err
			}
			if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
				return tx.EnqueueOutbox(ctx, &ledger.OutboxEntry{
					ID:            fmt.Sprintf("%s:%d:outbox", runID, seq),
					RunID:         runID,
					StepSeq:       seq,
					Status:        "HELD",
					DispatchAfter: now.Add(30 * time.Second),
					CreatedAt:     now,
					UpdatedAt:     now,
				})
			}); err != nil {
				return nil, err
			}
			report.Steps = append(report.Steps, PlanStep{
				StepSeq:       seq,
				Tool:          call.Tool,
				Reversibility: rev,
				State:         saga.StateOutboxHeld,
				ResourceKey:   meta.ResourceKey,
				Field:         meta.Field,
				Before:        meta.PreFlight,
				After:         meta.PreFlight,
				Reason:        "delayed_recall_window",
			})

		case policy.ActionAllow:
			if manifest.Spec.Reversibility == ocs.ReversibilityReadOnly {
				if err := e.coord.TransitionStep(ctx, runID, seq, saga.StateExecuting, nil); err != nil {
					return nil, err
				}
				outBytes, _ := json.Marshal(meta)
				if err := e.coord.TransitionStep(ctx, runID, seq, saga.StateCommitted, outBytes); err != nil {
					return nil, err
				}
				report.Steps = append(report.Steps, PlanStep{
					StepSeq:       seq,
					Tool:          call.Tool,
					Reversibility: rev,
					State:         saga.StateCommitted,
					ResourceKey:   meta.ResourceKey,
					Field:         meta.Field,
					Before:        meta.PreFlight,
					After:         meta.PreFlight,
				})
				break
			}
			if err := e.coord.TransitionStep(ctx, runID, seq, saga.StatePreSnapshot, nil); err != nil {
				return nil, err
			}
			if err := e.coord.TransitionStep(ctx, runID, seq, saga.StateExecuting, nil); err != nil {
				return nil, err
			}
			if manifest.Spec.Shadow != nil {
				fwdVal, err := resolveForwardValue(manifest.Spec.Shadow.ForwardValue, call.Input)
				if err != nil {
					return nil, fmt.Errorf("sim: render shadow forwardValue for %s: %w", call.Tool, err)
				}
				meta.ForwardValue = fwdVal
				e.overlay.Set(meta.ResourceKey, meta.Field, fwdVal)
			}
			outBytes, _ := json.Marshal(meta)
			if err := e.coord.TransitionStep(ctx, runID, seq, saga.StateCommitted, outBytes); err != nil {
				return nil, err
			}
			report.Steps = append(report.Steps, PlanStep{
				StepSeq:       seq,
				Tool:          call.Tool,
				Reversibility: rev,
				State:         saga.StateCommitted,
				ResourceKey:   meta.ResourceKey,
				Field:         meta.Field,
				Before:        meta.PreFlight,
				After:         meta.ForwardValue,
			})
		}
	}

	report.OverlayDiff = e.overlay.Diff()
	return report, nil
}

// RollbackShadowRun unwinds a shadow run in strict reverse step_seq order using
// saga.BuildRollbackPlan, enforcing strict_cas drift detection into dlq_entries.
func (e *ShadowEngine) RollbackShadowRun(ctx context.Context, runID string) (*RollbackReport, error) {
	plan, err := e.coord.BuildRollbackPlan(ctx, runID)
	if err != nil {
		return nil, err
	}
	report := &RollbackReport{RunID: runID}
	now := e.nowFn()

	for _, action := range plan {
		switch action.Action {
		case saga.ActionCancelOutbox:
			if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
				_, err := tx.CancelRunOutbox(ctx, runID, now)
				return err
			}); err != nil {
				return nil, err
			}
			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCancelledInOutbox, nil); err != nil {
				return nil, err
			}
			report.Outcomes = append(report.Outcomes, RollbackStepOutcome{
				StepSeq: action.StepSeq,
				Tool:    action.ToolName,
				State:   saga.StateCancelledInOutbox,
				Detail:  "cancelled in outbox queue",
			})

		case saga.ActionCompensate:
			var step *ledger.Step
			if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
				var err error
				step, err = tx.GetStep(ctx, runID, action.StepSeq)
				return err
			}); err != nil {
				return nil, err
			}
			var meta shadowMeta
			if len(step.OutputJSON) > 0 {
				_ = json.Unmarshal(step.OutputJSON, &meta)
			}
			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensating, step.OutputJSON); err != nil {
				return nil, err
			}
			manifest := e.manifests[action.ToolName]
			strictCAS := manifest != nil && manifest.Spec.DriftCheck != nil && manifest.Spec.DriftCheck.Mode == "strict_cas"

			if meta.ResourceKey != "" && meta.Field != "" {
				if strictCAS {
					if ok := e.overlay.CompareAndSwap(meta.ResourceKey, meta.Field, meta.ForwardValue, meta.PreFlight); !ok {
						observed, _ := e.overlay.Get(meta.ResourceKey, meta.Field)
						expBytes, _ := json.Marshal(meta.ForwardValue)
						obsBytes, _ := json.Marshal(observed)
						if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
							return tx.CreateDLQEntry(ctx, &ledger.DLQEntry{
								ID:                fmt.Sprintf("%s:%d:dlq", runID, action.StepSeq),
								RunID:             runID,
								StepSeq:           action.StepSeq,
								Reason:            "drift_detected",
								ExpectedStateJSON: expBytes,
								ObservedStateJSON: obsBytes,
								ErrorDetail:       "strict_cas mismatch during shadow rollback",
								CreatedAt:         now,
							})
						}); err != nil {
							return nil, err
						}
						if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensationFailedDLQ, obsBytes); err != nil {
							return nil, err
						}
						report.DLQCount++
						report.Outcomes = append(report.Outcomes, RollbackStepOutcome{
							StepSeq: action.StepSeq,
							Tool:    action.ToolName,
							State:   saga.StateCompensationFailedDLQ,
							Detail:  "strict_cas drift detected; preserved external value in overlay",
						})
						continue
					}
				} else {
					e.overlay.Set(meta.ResourceKey, meta.Field, meta.PreFlight)
				}
			}

			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensated, nil); err != nil {
				return nil, err
			}
			report.Outcomes = append(report.Outcomes, RollbackStepOutcome{
				StepSeq: action.StepSeq,
				Tool:    action.ToolName,
				State:   saga.StateCompensated,
				Detail:  "restored pre-flight state",
			})

		case saga.ActionSkipWithWarning, saga.ActionSkip:
			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensationSkipped, nil); err != nil {
				return nil, err
			}
			detail := "no compensation required"
			if action.Warning != "" {
				detail = action.Warning
			}
			report.Outcomes = append(report.Outcomes, RollbackStepOutcome{
				StepSeq: action.StepSeq,
				Tool:    action.ToolName,
				State:   saga.StateCompensationSkipped,
				Detail:  detail,
			})
		}
	}

	return report, nil
}

// SortedManifestNames returns manifest names in deterministic sorted order.
func SortedManifestNames(manifests map[string]*ocs.Manifest) []string {
	names := make([]string, 0, len(manifests))
	for k := range manifests {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func compileInputSchema(name string, schemaMap map[string]any) (*jsonschema.Schema, error) {
	b, err := json.Marshal(schemaMap)
	if err != nil {
		return nil, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	id := "https://sagad.io/schemas/sim/" + name + ".json"
	if err := c.AddResource(id, doc); err != nil {
		return nil, err
	}
	return c.Compile(id)
}

func resolveForwardValue(raw any, input map[string]any) (any, error) {
	s, ok := raw.(string)
	if !ok {
		return raw, nil
	}
	if !strings.Contains(s, "{{") {
		return s, nil
	}
	return renderSafeTemplate(s, map[string]any{"input": input})
}

func renderSafeTemplate(tmplStr string, data map[string]any) (string, error) {
	funcs := template.FuncMap{
		"urlquery": url.QueryEscape,
		"json": func(v any) (string, error) {
			b, err := json.Marshal(v)
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
		"printf": fmt.Sprintf,
	}
	t, err := template.New("shadow").Funcs(funcs).Option("missingkey=error").Parse(tmplStr)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}
