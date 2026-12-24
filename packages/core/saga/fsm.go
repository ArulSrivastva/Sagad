package saga

import (
	"errors"
	"fmt"
)

// ErrIllegalTransition is returned when a step state transition violates the FSM table.
var ErrIllegalTransition = errors.New("saga: illegal state transition")

// allowedTransitions encodes the complete deterministic step FSM.
// Terminal states intentionally have empty outbound transition slices.
var allowedTransitions = map[StepState][]StepState{
	StatePending:      {StateDenied, StatePreSnapshot, StateAwaitingGate, StateOutboxHeld, StateExecuting, StateFailed},
	StatePreSnapshot:  {StateAwaitingGate, StateOutboxHeld, StateExecuting, StateFailed},
	StateAwaitingGate: {StateRejected, StateOutboxHeld, StateExecuting},
	StateOutboxHeld:   {StateCancelledInOutbox, StateExecuting},
	StateExecuting:    {StateCommitted, StateFailed, StateUnknown},
	StateUnknown:      {StateCommitted, StateFailed, StateCompensating, StateCompensationFailedDLQ},
	StateCommitted:    {StateCompensating, StateCompensationSkipped},
	StateFailed:       {StateCompensating, StateCompensationSkipped, StateUnknown},
	StateCompensating: {StateCompensated, StateCompensationFailedDLQ, StateCompensating},

	StateDenied:                {},
	StateRejected:              {},
	StateCancelledInOutbox:     {},
	StateCompensated:           {},
	StateCompensationSkipped:   {},
	StateCompensationFailedDLQ: {},
}

// CanTransition reports whether transitioning from -> to is permitted by the FSM.
func CanTransition(from, to StepState) bool {
	for _, allowed := range allowedTransitions[from] {
		if allowed == to {
			return true
		}
	}
	return false
}

// ValidateTransition returns ErrIllegalTransition (wrapping from and to) if the
// requested transition is not permitted.
func ValidateTransition(from, to StepState) error {
	if !CanTransition(from, to) {
		return fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, from, to)
	}
	return nil
}
