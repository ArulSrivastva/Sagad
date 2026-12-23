package saga

// StepState represents a persisted state in the deterministic Sagad saga FSM.
type StepState string

const (
	// Non-terminal step states.
	StatePending      StepState = "PENDING"
	StatePreSnapshot  StepState = "PRE_SNAPSHOT"
	StateAwaitingGate StepState = "AWAITING_GATE"
	StateOutboxHeld   StepState = "OUTBOX_HELD"
	StateExecuting    StepState = "EXECUTING"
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
	RunCompensating         RunStatus = "COMPENSATING"
	RunCompensated          RunStatus = "COMPENSATED"
	RunPartiallyCompensated RunStatus = "PARTIALLY_COMPENSATED"
	RunFailed               RunStatus = "FAILED"
	RunAborted              RunStatus = "ABORTED"
)

// AllStepStates lists all 14 canonical StepState values.
var AllStepStates = []StepState{
	StatePending,
	StatePreSnapshot,
	StateAwaitingGate,
	StateOutboxHeld,
	StateExecuting,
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

var validStepStates = func() map[StepState]bool {
	m := make(map[StepState]bool, len(AllStepStates))
	for _, s := range AllStepStates {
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

// IsValidStepState reports whether s is one of the 14 canonical step states.
func IsValidStepState(s StepState) bool {
	return validStepStates[s]
}

// IsTerminal reports whether s is a terminal step state with no outbound transitions.
func IsTerminal(s StepState) bool {
	return terminalStepStates[s]
}
