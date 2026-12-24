package saga_test

import (
	"errors"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

func TestExhaustiveFSMMatrix(t *testing.T) {
	expectedAllowed := map[saga.StepState]map[saga.StepState]bool{
		saga.StatePending: {
			saga.StateDenied:       true,
			saga.StatePreSnapshot:  true,
			saga.StateAwaitingGate: true,
			saga.StateOutboxHeld:   true,
			saga.StateExecuting:    true,
			saga.StateFailed:       true,
		},
		saga.StatePreSnapshot: {
			saga.StateAwaitingGate: true,
			saga.StateOutboxHeld:   true,
			saga.StateExecuting:    true,
			saga.StateFailed:       true,
		},
		saga.StateAwaitingGate: {
			saga.StateRejected:   true,
			saga.StateOutboxHeld: true,
			saga.StateExecuting:  true,
		},
		saga.StateOutboxHeld: {
			saga.StateCancelledInOutbox: true,
			saga.StateExecuting:         true,
		},
		saga.StateExecuting: {
			saga.StateCommitted: true,
			saga.StateFailed:    true,
			saga.StateUnknown:   true,
		},
		saga.StateUnknown: {
			saga.StateCommitted:             true,
			saga.StateFailed:                true,
			saga.StateCompensating:          true,
			saga.StateCompensationFailedDLQ: true,
		},
		saga.StateCommitted: {
			saga.StateCompensating:        true,
			saga.StateCompensationSkipped: true,
		},
		saga.StateFailed: {
			saga.StateCompensating:        true,
			saga.StateCompensationSkipped: true,
			saga.StateUnknown:             true,
		},
		saga.StateCompensating: {
			saga.StateCompensated:           true,
			saga.StateCompensationFailedDLQ: true,
			saga.StateCompensating:          true,
		},
	}

	if len(saga.AllStepStates) != 15 {
		t.Fatalf("expected 15 states, got %d", len(saga.AllStepStates))
	}

	for _, from := range saga.AllStepStates {
		for _, to := range saga.AllStepStates {
			want := expectedAllowed[from][to]
			got := saga.CanTransition(from, to)
			if got != want {
				t.Errorf("CanTransition(%s, %s) = %v, want %v", from, to, got, want)
			}
			err := saga.ValidateTransition(from, to)
			if want && err != nil {
				t.Errorf("ValidateTransition(%s, %s) unexpected error: %v", from, to, err)
			}
			if !want && !errors.Is(err, saga.ErrIllegalTransition) {
				t.Errorf("ValidateTransition(%s, %s) = %v, want ErrIllegalTransition", from, to, err)
			}
		}
	}

	// Unknown state must fail closed.
	if err := saga.ValidateTransition(saga.StepState("BOGUS"), saga.StateExecuting); !errors.Is(err, saga.ErrIllegalTransition) {
		t.Fatalf("unknown state transition = %v, want ErrIllegalTransition", err)
	}
}

func TestStateHelpers(t *testing.T) {
	terminal := map[saga.StepState]bool{
		saga.StateDenied:                true,
		saga.StateRejected:              true,
		saga.StateCancelledInOutbox:     true,
		saga.StateCompensated:           true,
		saga.StateCompensationSkipped:   true,
		saga.StateCompensationFailedDLQ: true,
	}
	for _, s := range saga.AllStepStates {
		if !saga.IsValidStepState(s) {
			t.Errorf("IsValidStepState(%s) = false, want true", s)
		}
		if saga.IsTerminal(s) != terminal[s] {
			t.Errorf("IsTerminal(%s) = %v, want %v", s, saga.IsTerminal(s), terminal[s])
		}
	}
	if saga.IsValidStepState(saga.StepState("BOGUS")) {
		t.Error("IsValidStepState(BOGUS) = true, want false")
	}
	if !saga.IsValidRunStatus(saga.RunRollingBack) {
		t.Error("IsValidRunStatus(ROLLING_BACK) = false, want true")
	}
	if !saga.IsFencedRunStatus(saga.RunRollingBack) {
		t.Error("IsFencedRunStatus(ROLLING_BACK) = false, want true")
	}
}
