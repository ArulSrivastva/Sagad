package saga

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
)

// TransitionEvent carries the metadata passed to AuditRecorder inside the same
// database transaction that mutates steps.state or runs.status.
type TransitionEvent struct {
	RunID        string
	StepSeq      int
	StateFrom    StepState
	StateTo      StepState
	Payload      []byte
	RedactFields []string
	At           time.Time
}

// AuditRecorder persists an audit record inside the caller's active ledger.Tx.
type AuditRecorder interface {
	RecordTransition(ctx context.Context, tx ledger.Tx, ev TransitionEvent) error
}

type noopAuditRecorder struct{}

func (noopAuditRecorder) RecordTransition(context.Context, ledger.Tx, TransitionEvent) error {
	return nil
}

// RollbackActionType classifies the rollback operation for a step.
type RollbackActionType string

const (
	ActionCancelOutbox     RollbackActionType = "CANCEL_OUTBOX"
	ActionRejectGate       RollbackActionType = "REJECT_GATE"
	ActionAbortPending     RollbackActionType = "ABORT_PENDING"
	ActionAbortPreSnapshot RollbackActionType = "ABORT_PRE_SNAPSHOT"
	ActionReconcileUnknown RollbackActionType = "RECONCILE_UNKNOWN"
	ActionRetryCompensate  RollbackActionType = "RETRY_COMPENSATE"
	ActionCompensate       RollbackActionType = "COMPENSATE"
	ActionSkipWithWarning  RollbackActionType = "SKIP_WITH_WARNING"
	ActionSkip             RollbackActionType = "SKIP"
)

// WarningUnreversibleExposure flags committed irreversible steps during rollback planning.
const WarningUnreversibleExposure = "UNREVERSIBLE_EXPOSURE"

// RollbackAction represents a single ordered step in a rollback plan.
type RollbackAction struct {
	StepSeq       int
	ToolName      string
	Reversibility string
	State         StepState
	Action        RollbackActionType
	Warning       string
}

// Coordinator orchestrates deterministic saga lifecycle transitions, idempotency
// keys, step leases, and reverse-order rollback planning backed by run-ledger.
type Coordinator struct {
	store    ledger.LedgerStore
	recorder AuditRecorder
	nowFn    func() time.Time
}

// NewCoordinator constructs a Coordinator. If recorder is nil, a no-op recorder is used.
func NewCoordinator(store ledger.LedgerStore, recorder AuditRecorder) *Coordinator {
	if recorder == nil {
		recorder = noopAuditRecorder{}
	}
	return &Coordinator{
		store:    store,
		recorder: recorder,
		nowFn:    func() time.Time { return time.Now().UTC() },
	}
}

// StartRun creates a new run row in RUNNING status (mode defaults to "live").
func (c *Coordinator) StartRun(ctx context.Context, runID, policyVersion, onFailure string) error {
	return c.StartRunWithMode(ctx, runID, "live", policyVersion, onFailure)
}

// StartRunWithMode creates a new run row in RUNNING status with an explicit mode ("live" or "shadow").
func (c *Coordinator) StartRunWithMode(ctx context.Context, runID, mode, policyVersion, onFailure string) error {
	return c.store.WithTx(ctx, func(tx ledger.Tx) error {
		return c.StartRunWithAgentTx(ctx, tx, runID, "", mode, policyVersion, onFailure)
	})
}

// StartRunWithAgentTx creates a new run row bound to agentID inside the caller's tx.
func (c *Coordinator) StartRunWithAgentTx(ctx context.Context, tx ledger.Tx, runID, agentID, mode, policyVersion, onFailure string) error {
	now := c.nowFn()
	if mode == "" {
		mode = "live"
	}
	return tx.CreateRun(ctx, &ledger.Run{
		RunID:         runID,
		Status:        string(RunRunning),
		Mode:          mode,
		AgentID:       agentID,
		NextStepSeq:   1,
		PolicyVersion: policyVersion,
		OnFailure:     onFailure,
		CreatedAt:     now,
		UpdatedAt:     now,
	})
}

// UpdateRunStatus validates toStatus, updates runs.status, and emits an HMAC-SHA256
// audit_events row (with step_seq=0) inside a single transaction.
func (c *Coordinator) UpdateRunStatus(ctx context.Context, runID string, toStatus RunStatus, payloadJSON []byte) error {
	return c.store.WithTx(ctx, func(tx ledger.Tx) error {
		return c.UpdateRunStatusTx(ctx, tx, runID, toStatus, payloadJSON)
	})
}

// UpdateRunStatusTx validates toStatus, updates runs.status, and emits an audit event
// inside the caller's active ledger.Tx.
func (c *Coordinator) UpdateRunStatusTx(ctx context.Context, tx ledger.Tx, runID string, toStatus RunStatus, payloadJSON []byte) error {
	if !IsValidRunStatus(toStatus) {
		return fmt.Errorf("saga: invalid run status %q", toStatus)
	}
	run, err := tx.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	now := c.nowFn()
	if err := tx.UpdateRunStatus(ctx, runID, string(toStatus), now); err != nil {
		return err
	}
	return c.recorder.RecordTransition(ctx, tx, TransitionEvent{
		RunID:     runID,
		StepSeq:   0,
		StateFrom: StepState(run.Status),
		StateTo:   StepState(toStatus),
		Payload:   payloadJSON,
		At:        now,
	})
}

// RegisterStep derives deterministic forward and compensate idempotency keys
// and persists the step in PENDING state.
func (c *Coordinator) RegisterStep(ctx context.Context, runID string, stepSeq int, toolName, reversibility string, inputJSON []byte) (*ledger.Step, error) {
	var step *ledger.Step
	err := c.store.WithTx(ctx, func(tx ledger.Tx) error {
		var txErr error
		step, txErr = c.RegisterStepTx(ctx, tx, runID, stepSeq, toolName, reversibility, inputJSON)
		return txErr
	})
	if err != nil {
		return nil, err
	}
	return step, nil
}

// RegisterStepTx derives deterministic forward and compensate idempotency keys
// and persists the step in PENDING state inside the caller's active ledger.Tx.
func (c *Coordinator) RegisterStepTx(ctx context.Context, tx ledger.Tx, runID string, stepSeq int, toolName, reversibility string, inputJSON []byte) (*ledger.Step, error) {
	return c.RegisterStepWithCallKeyTx(ctx, tx, runID, stepSeq, toolName, reversibility, "", inputJSON)
}

// RegisterStepWithCallKeyTx persists a PENDING step with an optional client_call_key
// for retry deduplication inside the caller's active ledger.Tx.
func (c *Coordinator) RegisterStepWithCallKeyTx(ctx context.Context, tx ledger.Tx, runID string, stepSeq int, toolName, reversibility, clientCallKey string, inputJSON []byte) (*ledger.Step, error) {
	fwdKey, err := DeriveIdempotencyKey(runID, stepSeq, PhaseForward)
	if err != nil {
		return nil, err
	}
	cmpKey, err := DeriveIdempotencyKey(runID, stepSeq, PhaseCompensate)
	if err != nil {
		return nil, err
	}
	now := c.nowFn()
	step := &ledger.Step{
		ID:                       fmt.Sprintf("%s:%d", runID, stepSeq),
		RunID:                    runID,
		StepSeq:                  stepSeq,
		ToolName:                 toolName,
		Reversibility:            reversibility,
		State:                    string(StatePending),
		ForwardIdempotencyKey:    fwdKey,
		CompensateIdempotencyKey: cmpKey,
		ClientCallKey:            clientCallKey,
		InputJSON:                inputJSON,
		CreatedAt:                now,
		UpdatedAt:                now,
	}
	if err := tx.CreateStep(ctx, step); err != nil {
		return nil, err
	}
	return step, nil
}

// TransitionStep validates the FSM transition, updates steps.state, and invokes
// AuditRecorder inside a single atomic transaction (zero dual-writes).
func (c *Coordinator) TransitionStep(ctx context.Context, runID string, stepSeq int, toState StepState, outputJSON []byte) error {
	return c.store.WithTx(ctx, func(tx ledger.Tx) error {
		return c.TransitionStepTx(ctx, tx, runID, stepSeq, toState, outputJSON)
	})
}

// TransitionStepTx validates the FSM transition, updates steps.state, and invokes
// AuditRecorder inside the caller's active ledger.Tx.
func (c *Coordinator) TransitionStepTx(ctx context.Context, tx ledger.Tx, runID string, stepSeq int, toState StepState, outputJSON []byte) error {
	step, err := tx.GetStep(ctx, runID, stepSeq)
	if err != nil {
		return err
	}
	fromState := StepState(step.State)
	if err := ValidateTransition(fromState, toState); err != nil {
		return err
	}
	now := c.nowFn()
	if err := tx.UpdateStepState(ctx, runID, stepSeq, string(toState), outputJSON, now); err != nil {
		return err
	}
	return c.recorder.RecordTransition(ctx, tx, TransitionEvent{
		RunID:     runID,
		StepSeq:   stepSeq,
		StateFrom: fromState,
		StateTo:   toState,
		Payload:   outputJSON,
		At:        now,
	})
}

// AcquireLease attempts to claim or renew a time-bounded execution lease for a step.
func (c *Coordinator) AcquireLease(ctx context.Context, runID string, stepSeq int, owner string, ttl time.Duration) error {
	now := c.nowFn()
	return c.store.WithTx(ctx, func(tx ledger.Tx) error {
		return tx.AcquireStepLease(ctx, runID, stepSeq, owner, now, now.Add(ttl))
	})
}

// ReleaseLease releases an active execution lease held by owner.
func (c *Coordinator) ReleaseLease(ctx context.Context, runID string, stepSeq int, owner string) error {
	now := c.nowFn()
	return c.store.WithTx(ctx, func(tx ledger.Tx) error {
		return tx.ClearStepLease(ctx, runID, stepSeq, owner, now)
	})
}

// FindExpiredLeases returns steps in the given states whose lease has expired.
func (c *Coordinator) FindExpiredLeases(ctx context.Context, states []StepState, limit int) ([]*ledger.Step, error) {
	now := c.nowFn()
	rawStates := make([]string, len(states))
	for i, s := range states {
		rawStates[i] = string(s)
	}
	var out []*ledger.Step
	err := c.store.WithTx(ctx, func(tx ledger.Tx) error {
		var err error
		out, err = tx.ListExpiredStepLeases(ctx, rawStates, now, limit)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// IsProvenNonDispatched reports whether a FAILED step's output_json explicitly
// records proven_non_dispatched: true.
func IsProvenNonDispatched(outputJSON []byte) bool {
	if len(outputJSON) == 0 {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal(outputJSON, &m); err != nil {
		return false
	}
	v, ok := m["proven_non_dispatched"].(bool)
	return ok && v
}

// BuildRollbackPlan computes the ordered list of rollback actions strictly in
// reverse step_seq order (N down to 1). Every defined StepState is explicitly
// handled with no silent default fallthrough.
func (c *Coordinator) BuildRollbackPlan(ctx context.Context, runID string) ([]RollbackAction, error) {
	var steps []*ledger.Step
	err := c.store.WithTx(ctx, func(tx ledger.Tx) error {
		var err error
		steps, err = tx.ListSteps(ctx, runID)
		return err
	})
	if err != nil {
		return nil, err
	}

	var plan []RollbackAction
	for i := len(steps) - 1; i >= 0; i-- {
		s := steps[i]
		state := StepState(s.State)
		switch state {
		case StateDenied, StateRejected, StateCancelledInOutbox, StateCompensated, StateCompensationSkipped, StateCompensationFailedDLQ:
			// No rollback action to dispatch. StateCompensationFailedDLQ remains unresolved
			// so the run-status invariant prevents reporting COMPENSATED.
			continue

		case StatePending:
			plan = append(plan, RollbackAction{
				StepSeq:       s.StepSeq,
				ToolName:      s.ToolName,
				Reversibility: s.Reversibility,
				State:         state,
				Action:        ActionAbortPending,
			})

		case StatePreSnapshot:
			plan = append(plan, RollbackAction{
				StepSeq:       s.StepSeq,
				ToolName:      s.ToolName,
				Reversibility: s.Reversibility,
				State:         state,
				Action:        ActionAbortPreSnapshot,
			})

		case StateAwaitingGate:
			plan = append(plan, RollbackAction{
				StepSeq:       s.StepSeq,
				ToolName:      s.ToolName,
				Reversibility: s.Reversibility,
				State:         state,
				Action:        ActionRejectGate,
			})

		case StateOutboxHeld:
			plan = append(plan, RollbackAction{
				StepSeq:       s.StepSeq,
				ToolName:      s.ToolName,
				Reversibility: s.Reversibility,
				State:         state,
				Action:        ActionCancelOutbox,
			})

		case StateExecuting, StateUnknown:
			plan = append(plan, RollbackAction{
				StepSeq:       s.StepSeq,
				ToolName:      s.ToolName,
				Reversibility: s.Reversibility,
				State:         state,
				Action:        ActionReconcileUnknown,
			})

		case StateCompensating:
			plan = append(plan, RollbackAction{
				StepSeq:       s.StepSeq,
				ToolName:      s.ToolName,
				Reversibility: s.Reversibility,
				State:         state,
				Action:        ActionRetryCompensate,
			})

		case StateFailed:
			if !IsProvenNonDispatched(s.OutputJSON) {
				plan = append(plan, RollbackAction{
					StepSeq:       s.StepSeq,
					ToolName:      s.ToolName,
					Reversibility: s.Reversibility,
					State:         state,
					Action:        ActionReconcileUnknown,
				})
			}

		case StateCommitted:
			switch s.Reversibility {
			case "reversible":
				plan = append(plan, RollbackAction{
					StepSeq:       s.StepSeq,
					ToolName:      s.ToolName,
					Reversibility: s.Reversibility,
					State:         state,
					Action:        ActionCompensate,
				})
			case "irreversible", "delayed_recall":
				plan = append(plan, RollbackAction{
					StepSeq:       s.StepSeq,
					ToolName:      s.ToolName,
					Reversibility: s.Reversibility,
					State:         state,
					Action:        ActionSkipWithWarning,
					Warning:       WarningUnreversibleExposure,
				})
			case "read_only":
				plan = append(plan, RollbackAction{
					StepSeq:       s.StepSeq,
					ToolName:      s.ToolName,
					Reversibility: s.Reversibility,
					State:         state,
					Action:        ActionSkip,
				})
			default:
				return nil, fmt.Errorf("%w: step %d has unrecognized reversibility %q", ErrUnknownStepState, s.StepSeq, s.Reversibility)
			}

		default:
			return nil, fmt.Errorf("%w: step %d has unrecognized state %q", ErrUnknownStepState, s.StepSeq, s.State)
		}
	}
	return plan, nil
}
