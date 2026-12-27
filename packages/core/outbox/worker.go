// Package outbox implements the transactional delayed-recall outbox-worker.
package outbox

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

const (
	defaultTick          = 500 * time.Millisecond
	defaultBatchSize     = 10
	defaultLeaseDuration = 30 * time.Second
)

// Config configures the outbox polling worker.
type Config struct {
	WorkerID      string
	Tick          time.Duration
	BatchSize     int
	LeaseDuration time.Duration
	Logger        *slog.Logger
}

// Worker polls run-ledger for due HELD (or expired DISPATCHING) outbox rows
// and dispatches them through comp-runner.
type Worker struct {
	cfg       Config
	store     ledger.LedgerStore
	coord     *saga.Coordinator
	runner    *runner.Runner
	manifests map[string]*ocs.Manifest
	logger    *slog.Logger
	nowFn     func() time.Time
	wg        sync.WaitGroup
}

// NewWorker constructs an outbox Worker with safe defaults.
func NewWorker(cfg Config, store ledger.LedgerStore, coord *saga.Coordinator, r *runner.Runner, manifests map[string]*ocs.Manifest) *Worker {
	if cfg.WorkerID == "" {
		cfg.WorkerID = "outbox-" + time.Now().UTC().Format("150405.000000000")
	}
	if cfg.Tick <= 0 {
		cfg.Tick = defaultTick
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = defaultBatchSize
	}
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = defaultLeaseDuration
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Worker{
		cfg:       cfg,
		store:     store,
		coord:     coord,
		runner:    r,
		manifests: manifests,
		logger:    logger,
		nowFn:     func() time.Time { return time.Now().UTC() },
	}
}

// Run polls outbox_queue until ctx is cancelled, draining all in-flight dispatches
// before returning (zero goroutine leaks under -race).
func (w *Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(w.cfg.Tick)
	defer ticker.Stop()
	defer w.wg.Wait()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := w.PollOnce(ctx); err != nil && ctx.Err() == nil {
				w.logger.Error("outbox poll failed", "worker_id", w.cfg.WorkerID, "error", err)
			}
		}
	}
}

// PollOnce claims up to BatchSize due entries and dispatches them sequentially.
func (w *Worker) PollOnce(ctx context.Context) error {
	now := w.nowFn()
	var claimed []*ledger.OutboxEntry
	err := w.store.WithTx(ctx, func(tx ledger.Tx) error {
		var txErr error
		claimed, txErr = tx.ClaimOutboxBatch(ctx, w.cfg.WorkerID, now, now.Add(w.cfg.LeaseDuration), w.cfg.BatchSize)
		return txErr
	})
	if err != nil {
		return fmt.Errorf("outbox: claim batch: %w", err)
	}
	for _, entry := range claimed {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		w.wg.Add(1)
		func(e *ledger.OutboxEntry) {
			defer w.wg.Done()
			if err := w.dispatchEntry(ctx, e); err != nil {
				w.logger.Error("outbox dispatch failed",
					"worker_id", w.cfg.WorkerID,
					"run_id", e.RunID,
					"step_seq", e.StepSeq,
					"error", err,
				)
			}
		}(entry)
	}
	return nil
}

func (w *Worker) dispatchEntry(ctx context.Context, entry *ledger.OutboxEntry) error {
	now := w.nowFn()

	var step *ledger.Step
	var cancelled bool
	err := w.store.WithTx(ctx, func(tx ledger.Tx) error {
		run, txErr := tx.GetRun(ctx, entry.RunID)
		if txErr != nil {
			return txErr
		}
		step, txErr = tx.GetStep(ctx, entry.RunID, entry.StepSeq)
		if txErr != nil {
			return txErr
		}
		if saga.IsFencedRunStatus(saga.RunStatus(run.Status)) {
			cancelled = true
			if saga.StepState(step.State) == saga.StateOutboxHeld {
				if err := w.coord.TransitionStepTx(ctx, tx, entry.RunID, entry.StepSeq, saga.StateCancelledInOutbox, []byte(`{"reason":"run_fenced"}`)); err != nil {
					return err
				}
			}
			return tx.UpdateOutboxStatus(ctx, entry.ID, "CANCELLED", now)
		}
		if saga.StepState(step.State) != saga.StateOutboxHeld {
			cancelled = true
			return tx.UpdateOutboxStatus(ctx, entry.ID, "CANCELLED", now)
		}
		if err := tx.AcquireStepLease(ctx, entry.RunID, entry.StepSeq, w.cfg.WorkerID, now, now.Add(w.cfg.LeaseDuration)); err != nil {
			return err
		}
		return w.coord.TransitionStepTx(ctx, tx, entry.RunID, entry.StepSeq, saga.StateExecuting, nil)
	})
	if err != nil {
		return err
	}
	if cancelled {
		return nil
	}
	defer func() {
		_ = w.coord.ReleaseLease(context.WithoutCancel(ctx), entry.RunID, entry.StepSeq, w.cfg.WorkerID)
	}()

	manifest, ok := w.manifests[step.ToolName]
	if !ok {
		return w.markFailed(ctx, entry.ID, entry.RunID, entry.StepSeq, fmt.Sprintf("missing manifest for %s", step.ToolName), true)
	}

	var input map[string]any
	if len(step.InputJSON) > 0 {
		_ = json.Unmarshal(step.InputJSON, &input)
	}
	tc := runner.TemplateContext{
		Input: input,
		Tx: runner.TxMeta{
			RunID:                    step.RunID,
			StepID:                   step.ID,
			StepSeq:                  step.StepSeq,
			ForwardIdempotencyKey:    step.ForwardIdempotencyKey,
			CompensateIdempotencyKey: step.CompensateIdempotencyKey,
		},
	}

	res, execErr := w.runner.RunForward(ctx, manifest, tc)
	persistCtx := context.WithoutCancel(ctx)
	if execErr != nil {
		if !runner.IsProvenNonDispatchedError(execErr) {
			return w.markUnknown(persistCtx, entry.ID, entry.RunID, entry.StepSeq, execErr.Error())
		}
		return w.markFailed(persistCtx, entry.ID, entry.RunID, entry.StepSeq, execErr.Error(), true)
	}

	outBytes, _ := json.Marshal(res.Extracted)
	doneAt := w.nowFn()
	return w.store.WithTx(persistCtx, func(tx ledger.Tx) error {
		if err := w.coord.TransitionStepTx(persistCtx, tx, entry.RunID, entry.StepSeq, saga.StateCommitted, outBytes); err != nil {
			return err
		}
		return tx.UpdateOutboxStatus(persistCtx, entry.ID, "DISPATCHED", doneAt)
	})
}

func (w *Worker) markFailed(ctx context.Context, outboxID, runID string, stepSeq int, reason string, provenNonDispatched bool) error {
	now := w.nowFn()
	errPayload, _ := json.Marshal(map[string]any{
		"error":                 reason,
		"proven_non_dispatched": provenNonDispatched,
	})
	return w.store.WithTx(ctx, func(tx ledger.Tx) error {
		if err := w.coord.TransitionStepTx(ctx, tx, runID, stepSeq, saga.StateFailed, errPayload); err != nil {
			return err
		}
		return tx.UpdateOutboxStatus(ctx, outboxID, "CANCELLED", now)
	})
}

func (w *Worker) markUnknown(ctx context.Context, outboxID, runID string, stepSeq int, reason string) error {
	now := w.nowFn()
	errPayload, _ := json.Marshal(map[string]any{
		"error": reason,
	})
	return w.store.WithTx(ctx, func(tx ledger.Tx) error {
		if err := w.coord.TransitionStepTx(ctx, tx, runID, stepSeq, saga.StateUnknown, errPayload); err != nil {
			return err
		}
		return tx.UpdateOutboxStatus(ctx, outboxID, "CANCELLED", now)
	})
}
