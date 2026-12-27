package saga

import "errors"

var (
	// ErrUnknownStepState is returned when a persisted step holds an unrecognized state.
	ErrUnknownStepState = errors.New("saga: unknown step state")
	// ErrRunFenced is returned when mutating operations target a rolling-back or terminal run.
	ErrRunFenced = errors.New("saga: run is fenced")
	// ErrRunOwnerMismatch is returned when an agent attempts to access a run owned by another agent.
	ErrRunOwnerMismatch = errors.New("saga: run owner mismatch")
	// ErrOperatorIDRequired is returned when an operator mutation omits operator_id.
	ErrOperatorIDRequired = errors.New("saga: operator_id is required")
)

// StepState represents a persisted state in the deterministic Sagad saga FSM.
type StepState string

const (
	// Non-terminal step states.
	StatePending      StepState = "PENDING"
	StatePreSnapshot  StepState = "PRE_SNAPSHOT"
	StateAwaitingGate StepState = "AWAITING_GATE"
	StateOutboxHeld   StepState = "OUTBOX_HELD"
	StateExecuting    StepState = "EXECUTING"
	StateUnknown      StepState = "UNKNOWN"
	StateCommitted    StepState = "COMMITTED"
	StateFailed       StepState = "FAILED"
	StateCompensating StepState = "COMPENSATING"

	// Terminal step states (no outbound transitions permitted).
	StateDenied                StepState = "DENIED"
	StateRejected              StepState = "REJECTED"
	StateCancelledInOutbox     StepState = "CANCELLED_IN_OUTBOX"
	StateCompensated           StepState = "COMPENSATED"
	StateCompensationSkipped   StepState = "COMPENSATION_SKIPPED"
	StateCompensationFailedDLQ StepState = "COMPENSATION_FAILED_DLQ"
)

// RunStatus represents the overall lifecycle status of a saga run.
type RunStatus string

const (
	RunRunning              RunStatus = "RUNNING"
	RunAwaitingGate         RunStatus = "AWAITING_GATE"
	RunCompleted            RunStatus = "COMPLETED"
	RunRollingBack          RunStatus = "ROLLING_BACK"
	RunCompensating         RunStatus = "COMPENSATING"
	RunCompensated          RunStatus = "COMPENSATED"
	RunPartiallyCompensated RunStatus = "PARTIALLY_COMPENSATED"
	RunUndoWindowExpired    RunStatus = "UNDO_WINDOW_EXPIRED"
	RunFailed               RunStatus = "FAILED"
	RunAborted              RunStatus = "ABORTED"
)

// AllStepStates lists all 15 canonical StepState values.
var AllStepStates = []StepState{
	StatePending,
	StatePreSnapshot,
	StateAwaitingGate,
	StateOutboxHeld,
	StateExecuting,
	StateUnknown,
	StateCommitted,
	StateFailed,
	StateCompensating,
	StateDenied,
	StateRejected,
	StateCancelledInOutbox,
	StateCompensated,
	StateCompensationSkipped,
	StateCompensationFailedDLQ,
}

// AllRunStatuses lists all 9 canonical RunStatus values.
var AllRunStatuses = []RunStatus{
	RunRunning,
	RunAwaitingGate,
	RunCompleted,
	RunRollingBack,
	RunCompensating,
	RunCompensated,
	RunPartiallyCompensated,
	RunUndoWindowExpired,
	RunFailed,
	RunAborted,
}

var validStepStates = func() map[StepState]bool {
	m := make(map[StepState]bool, len(AllStepStates))
	for _, s := range AllStepStates {
		m[s] = true
	}
	return m
}()

var validRunStatuses = func() map[RunStatus]bool {
	m := make(map[RunStatus]bool, len(AllRunStatuses))
	for _, s := range AllRunStatuses {
		m[s] = true
	}
	return m
}()

var terminalStepStates = map[StepState]bool{
	StateDenied:                true,
	StateRejected:              true,
	StateCancelledInOutbox:     true,
	StateCompensated:           true,
	StateCompensationSkipped:   true,
	StateCompensationFailedDLQ: true,
}

// IsValidStepState reports whether s is one of the 15 canonical step states.
func IsValidStepState(s StepState) bool {
	return validStepStates[s]
}

// IsValidRunStatus reports whether s is one of the 9 canonical run statuses.
func IsValidRunStatus(s RunStatus) bool {
	return validRunStatuses[s]
}

// IsFencedRunStatus reports whether a run in status s must reject new forward executions,
// gate approvals, and outbox dispatches.
func IsFencedRunStatus(s RunStatus) bool {
	switch s {
	case RunRollingBack, RunCompensating, RunCompensated, RunPartiallyCompensated, RunUndoWindowExpired, RunAborted:
		return true
	default:
		return false
	}
}

// IsTerminalRunStatus reports whether a run status is terminal for rollback purposes.
func IsTerminalRunStatus(s RunStatus) bool {
	switch s {
	case RunCompensated, RunPartiallyCompensated, RunUndoWindowExpired, RunAborted:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether s is a terminal step state with no outbound transitions.
func IsTerminal(s StepState) bool {
	return terminalStepStates[s]
}
