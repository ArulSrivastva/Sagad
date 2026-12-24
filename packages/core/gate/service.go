// Package gate implements durable commit gates and HMAC-SHA256 approval callbacks.
package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

// ErrConflict is returned when approving or rejecting a step not in AWAITING_GATE.
var ErrConflict = errors.New("gate: step is not awaiting approval")

// Config configures the durable commit gate service.
type Config struct {
	WebhookURL          string
	WebhookSecret       []byte
	AllowPrivateNetwork bool
	HTTPTimeout         time.Duration
}

// Service manages durable AWAITING_GATE pauses backed strictly by run-ledger
// (zero in-memory goroutine waits; paused steps survive daemon restarts).
type Service struct {
	cfg            Config
	store          ledger.LedgerStore
	coord          *saga.Coordinator
	httpClient     *http.Client
	nowFn          func() time.Time
	OnApproved     func(ctx context.Context, runID string, stepSeq int, operatorID, reason string) error
	OnAutoRollback func(ctx context.Context, runID, operatorID, reason string) error
}

// NewService constructs a durable gate Service.
func NewService(cfg Config, store ledger.LedgerStore, coord *saga.Coordinator) *Service {
	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Service{
		cfg:        cfg,
		store:      store,
		coord:      coord,
		httpClient: &http.Client{Timeout: timeout},
		nowFn:      func() time.Time { return time.Now().UTC() },
	}
}

// NotifyGate emits a signed approval webhook for a step paused in AWAITING_GATE.
func (s *Service) NotifyGate(ctx context.Context, payload GatePayload) error {
	if payload.TimestampUnix == 0 {
		payload.TimestampUnix = s.nowFn().Unix()
	}
	return s.postSignedWebhook(ctx, payload)
}

// ApproveStep verifies operator_id, checks the run fence inside WithTx, verifies
// the step is durably AWAITING_GATE, records operator audit metadata, and invokes OnApproved.
func (s *Service) ApproveStep(ctx context.Context, runID string, stepSeq int, operatorID, reason string) error {
	if strings.TrimSpace(operatorID) == "" {
		return saga.ErrOperatorIDRequired
	}
	payload, _ := json.Marshal(map[string]any{
		"operator_id": operatorID,
		"reason":      reason,
		"decision":    "approve",
	})
	if err := s.store.WithTx(ctx, func(tx ledger.Tx) error {
		run, err := tx.GetRun(ctx, runID)
		if err != nil {
			return err
		}
		if saga.IsFencedRunStatus(saga.RunStatus(run.Status)) {
			return fmt.Errorf("%w: run %s is in status %s", saga.ErrRunFenced, runID, run.Status)
		}
		step, err := tx.GetStep(ctx, runID, stepSeq)
		if err != nil {
			return err
		}
		if saga.StepState(step.State) != saga.StateAwaitingGate {
			return fmt.Errorf("%w: %s:%d is in state %s", ErrConflict, runID, stepSeq, step.State)
		}
		return s.coord.TransitionStepTx(ctx, tx, runID, stepSeq, saga.StateExecuting, payload)
	}); err != nil {
		return err
	}
	if s.OnApproved != nil {
		return s.OnApproved(ctx, runID, stepSeq, operatorID, reason)
	}
	return nil
}

// RejectStep verifies operator_id, checks the step is durably AWAITING_GATE, transitions
// it to REJECTED with operator/reason audit metadata, and triggers OnAutoRollback if configured.
func (s *Service) RejectStep(ctx context.Context, runID string, stepSeq int, operatorID, reason string) error {
	if strings.TrimSpace(operatorID) == "" {
		return saga.ErrOperatorIDRequired
	}
	var run *ledger.Run
	payload, _ := json.Marshal(map[string]any{
		"operator_id": operatorID,
		"reason":      reason,
		"decision":    "reject",
	})
	if err := s.store.WithTx(ctx, func(tx ledger.Tx) error {
		var err error
		run, err = tx.GetRun(ctx, runID)
		if err != nil {
			return err
		}
		step, err := tx.GetStep(ctx, runID, stepSeq)
		if err != nil {
			return err
		}
		if saga.StepState(step.State) != saga.StateAwaitingGate {
			return fmt.Errorf("%w: %s:%d is in state %s", ErrConflict, runID, stepSeq, step.State)
		}
		return s.coord.TransitionStepTx(ctx, tx, runID, stepSeq, saga.StateRejected, payload)
	}); err != nil {
		return err
	}
	if run.OnFailure == "auto_rollback" && s.OnAutoRollback != nil {
		return s.OnAutoRollback(ctx, runID, operatorID, reason)
	}
	return nil
}
