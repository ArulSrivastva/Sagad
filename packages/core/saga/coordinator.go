package saga

import (
	"context"
	"fmt"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
)

// TransitionEvent carries the metadata passed to AuditRecorder inside the same
// database transaction that mutates steps.state.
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
// PR #5 provides the HMAC-SHA256 hash-chained implementation.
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
	ActionCancelOutbox    RollbackActionType = "CANCEL_OUTBOX"
	ActionCompensate      RollbackActionType = "COMPENSATE"
	ActionSkipWithWarning RollbackActionType = "SKIP_WITH_WARNING"
	ActionSkip            RollbackActionType = "SKIP"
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
	now := c.nowFn()
	return c.store.WithTx(ctx, func(tx ledger.Tx) error {
		return tx.CreateRun(ctx, &ledger.Run{
			RunID:         runID,
			Status:        string(RunRunning),
			Mode:          mode,
			PolicyVersion: policyVersion,
			OnFailure:     onFailure,
			CreatedAt:     now,
			UpdatedAt:     now,
		})
	})
}

// RegisterStep derives deterministic forward and compensate idempotency keys
// and persists the step in PENDING state.
func (c *Coordinator) RegisterStep(ctx context.Context, runID string, stepSeq int, toolName, reversibility string, inputJSON []byte) (*ledger.Step, error) {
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
		InputJSON:                inputJSON,
		CreatedAt:                now,
		UpdatedAt:                now,
	}
	if err := c.store.WithTx(ctx, func(tx ledger.Tx) error {
		return tx.CreateStep(ctx, step)
	}); err != nil {
		return nil, err
	}
	return step, nil
}

// TransitionStep validates the FSM transition, updates steps.state, and invokes
// AuditRecorder inside a single atomic transaction (zero dual-writes).
func (c *Coordinator) TransitionStep(ctx context.Context, runID string, stepSeq int, toState StepState, outputJSON []byte) error {
	now := c.nowFn()
	return c.store.WithTx(ctx, func(tx ledger.Tx) error {
		step, err := tx.GetStep(ctx, runID, stepSeq)
		if err != nil {
			return err
		}
		fromState := StepState(step.State)
		if err := ValidateTransition(fromState, toState); err != nil {
			return err
		}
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

// BuildRollbackPlan computes the ordered list of rollback actions strictly in
// reverse step_seq order (N down to 1).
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
		case StateOutboxHeld:
			plan = append(plan, RollbackAction{
				StepSeq:       s.StepSeq,
				ToolName:      s.ToolName,
				Reversibility: s.Reversibility,
				State:         state,
				Action:        ActionCancelOutbox,
			})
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
			case "irreversible":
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
			}
		}
	}
	return plan, nil
}
