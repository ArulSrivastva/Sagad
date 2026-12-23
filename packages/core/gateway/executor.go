// Package gateway implements the live Executor, MCP 2026-07-28 HTTP proxy,
// Admin gRPC service, and principal separation auth.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

var (
	// ErrPolicyDenied is returned when policy-engine denies a tool call (-32002).
	ErrPolicyDenied = errors.New("POLICY_DENIED")
	// ErrAwaitingGate is returned when a tool call pauses at a commit gate (-32003).
	ErrAwaitingGate = errors.New("AWAITING_GATE")
)

// GateError carries structured metadata for JSON-RPC -32003 responses.
type GateError struct {
	RunID    string `json:"run_id"`
	StepSeq  int    `json:"step_seq"`
	ToolName string `json:"tool_name"`
	Reason   string `json:"reason"`
}

func (e *GateError) Error() string {
	return fmt.Sprintf("AWAITING_GATE: %s:%d (%s): %s", e.RunID, e.StepSeq, e.ToolName, e.Reason)
}

func (e *GateError) Unwrap() error { return ErrAwaitingGate }

// CallRequest represents a normalized agent tool call entering the gateway.
type CallRequest struct {
	RunID    string
	ToolName string
	Input    map[string]any
}

// CallResult summarizes the outcome of a live tool call.
type CallResult struct {
	RunID     string         `json:"run_id"`
	StepSeq   int            `json:"step_seq"`
	State     saga.StepState `json:"state"`
	Extracted map[string]any `json:"extracted,omitempty"`
	Message   string         `json:"message,omitempty"`
}

// Executor coordinates policy checks, snapshots, live runner execution, outbox
// queueing, commit-gate pauses, reverse-order rollback, and expired-lease reaping.
type Executor struct {
	store     ledger.LedgerStore
	coord     *saga.Coordinator
	policyEng *policy.Engine
	runner    *runner.Runner
	gateSvc   *gate.Service
	manifests map[string]*ocs.Manifest
	workerID  string
	leaseTTL  time.Duration
	nowFn     func() time.Time
}

// NewExecutor constructs an Executor wired to all core components.
func NewExecutor(
	store ledger.LedgerStore,
	coord *saga.Coordinator,
	pe *policy.Engine,
	r *runner.Runner,
	gateSvc *gate.Service,
	manifests map[string]*ocs.Manifest,
) *Executor {
	e := &Executor{
		store:     store,
		coord:     coord,
		policyEng: pe,
		runner:    r,
		gateSvc:   gateSvc,
		manifests: manifests,
		workerID:  "sagad-exec-1",
		leaseTTL:  30 * time.Second,
		nowFn:     func() time.Time { return time.Now().UTC() },
	}
	if gateSvc != nil {
		gateSvc.OnApproved = e.executeApprovedStep
		gateSvc.OnAutoRollback = func(ctx context.Context, runID string) error {
			_, err := e.RollbackRun(ctx, runID)
			return err
		}
	}
	return e
}

// WithLeaseTTL overrides the step execution lease duration (default 30s).
func (e *Executor) WithLeaseTTL(ttl time.Duration) *Executor {
	if ttl > 0 {
		e.leaseTTL = ttl
	}
	return e
}

// ExecuteToolCall runs one agent tool call through policy, preflight, and routing.
func (e *Executor) ExecuteToolCall(ctx context.Context, req CallRequest) (*CallResult, error) {
	if req.RunID == "" {
		return nil, errors.New("gateway: run_id must not be empty")
	}
	stepSeq, err := e.ensureRunAndNextSeq(ctx, req.RunID)
	if err != nil {
		return nil, err
	}

	inputJSON, _ := json.Marshal(req.Input)
	dec := e.policyEng.Evaluate(policy.EvalRequest{
		ToolName: req.ToolName,
		Mode:     "live",
		Input:    req.Input,
	})

	if dec.Action == policy.ActionDeny {
		rev := dec.Reversibility
		if rev == "" {
			rev = "unknown"
		}
		if _, err := e.coord.RegisterStep(ctx, req.RunID, stepSeq, req.ToolName, rev, inputJSON); err != nil {
			return nil, err
		}
		denyPayload, _ := json.Marshal(map[string]any{"rule_id": dec.RuleID, "reason": dec.Reason})
		if err := e.coord.TransitionStep(ctx, req.RunID, stepSeq, saga.StateDenied, denyPayload); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %s (%s)", ErrPolicyDenied, dec.RuleID, dec.Reason)
	}

	manifest := dec.Manifest
	step, err := e.coord.RegisterStep(ctx, req.RunID, stepSeq, req.ToolName, dec.Reversibility, inputJSON)
	if err != nil {
		return nil, err
	}

	tc := runner.TemplateContext{
		Input: req.Input,
		Tx: runner.TxMeta{
			RunID:                    step.RunID,
			StepID:                   step.ID,
			StepSeq:                  step.StepSeq,
			ForwardIdempotencyKey:    step.ForwardIdempotencyKey,
			CompensateIdempotencyKey: step.CompensateIdempotencyKey,
		},
	}

	// Execute preflight snapshot when manifest declares one.
	if manifest.Spec.Preflight != nil {
		if err := e.coord.TransitionStep(ctx, req.RunID, stepSeq, saga.StatePreSnapshot, nil); err != nil {
			return nil, err
		}
		pre, err := e.runner.RunPreflight(ctx, manifest, tc)
		if err != nil {
			errBytes, _ := json.Marshal(map[string]any{"error": err.Error()})
			_ = e.coord.TransitionStep(ctx, req.RunID, stepSeq, saga.StateFailed, errBytes)
			return nil, err
		}
		tc.Preflight = pre.Extracted
		snapBytes, _ := json.Marshal(pre.Extracted)
		now := e.nowFn()
		if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
			return tx.SavePreSnapshot(ctx, &ledger.PreSnapshot{
				ID:          fmt.Sprintf("%s:%d:snap", req.RunID, stepSeq),
				RunID:       req.RunID,
				StepSeq:     stepSeq,
				PayloadJSON: snapBytes,
				CapturedAt:  now,
			})
		}); err != nil {
			return nil, err
		}
	}

	switch dec.Action {
	case policy.ActionGateApproval:
		gateBytes, _ := json.Marshal(map[string]any{"rule_id": dec.RuleID, "reason": dec.Reason})
		if err := e.coord.TransitionStep(ctx, req.RunID, stepSeq, saga.StateAwaitingGate, gateBytes); err != nil {
			return nil, err
		}
		if e.gateSvc != nil {
			_ = e.gateSvc.NotifyGate(ctx, gate.GatePayload{
				RunID:         req.RunID,
				StepSeq:       stepSeq,
				ToolName:      req.ToolName,
				Reversibility: dec.Reversibility,
				Input:         req.Input,
				PreSnapshot:   tc.Preflight,
				Reason:        dec.Reason,
			})
		}
		return nil, &GateError{
			RunID:    req.RunID,
			StepSeq:  stepSeq,
			ToolName: req.ToolName,
			Reason:   dec.Reason,
		}

	case policy.ActionDelayOutbox:
		window := parseRecallWindow(manifest.Spec.RecallWindow)
		now := e.nowFn()
		if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
			if err := tx.UpdateStepState(ctx, req.RunID, stepSeq, string(saga.StateOutboxHeld), nil, now); err != nil {
				return err
			}
			return tx.EnqueueOutbox(ctx, &ledger.OutboxEntry{
				ID:            fmt.Sprintf("%s:%d:outbox", req.RunID, stepSeq),
				RunID:         req.RunID,
				StepSeq:       stepSeq,
				Status:        "HELD",
				DispatchAfter: now.Add(window),
				CreatedAt:     now,
				UpdatedAt:     now,
			})
		}); err != nil {
			return nil, err
		}
		return &CallResult{
			RunID:   req.RunID,
			StepSeq: stepSeq,
			State:   saga.StateOutboxHeld,
			Message: fmt.Sprintf("held in outbox for %s", window),
		}, nil

	default: // ActionAllow
		return e.executeForwardWithLease(ctx, manifest, step, tc)
	}
}

func (e *Executor) executeApprovedStep(ctx context.Context, runID string, stepSeq int, _, _ string) error {
	var step *ledger.Step
	var snap *ledger.PreSnapshot
	if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
		var err error
		step, err = tx.GetStep(ctx, runID, stepSeq)
		if err != nil {
			return err
		}
		snap, _ = tx.GetPreSnapshot(ctx, runID, stepSeq)
		return nil
	}); err != nil {
		return err
	}
	manifest, ok := e.manifests[step.ToolName]
	if !ok {
		return fmt.Errorf("gateway: missing manifest %s", step.ToolName)
	}
	var input, pre map[string]any
	_ = json.Unmarshal(step.InputJSON, &input)
	if snap != nil {
		_ = json.Unmarshal(snap.PayloadJSON, &pre)
	}
	tc := runner.TemplateContext{
		Input:     input,
		Preflight: pre,
		Tx: runner.TxMeta{
			RunID:                    step.RunID,
			StepID:                   step.ID,
			StepSeq:                  step.StepSeq,
			ForwardIdempotencyKey:    step.ForwardIdempotencyKey,
			CompensateIdempotencyKey: step.CompensateIdempotencyKey,
		},
	}
	_, err := e.executeForwardWithLease(ctx, manifest, step, tc)
	return err
}

func (e *Executor) executeForwardWithLease(ctx context.Context, manifest *ocs.Manifest, step *ledger.Step, tc runner.TemplateContext) (*CallResult, error) {
	if err := e.coord.AcquireLease(ctx, step.RunID, step.StepSeq, e.workerID, e.leaseTTL); err != nil {
		return nil, err
	}
	defer func() { _ = e.coord.ReleaseLease(context.WithoutCancel(ctx), step.RunID, step.StepSeq, e.workerID) }()

	if saga.StepState(step.State) != saga.StateExecuting {
		if err := e.coord.TransitionStep(ctx, step.RunID, step.StepSeq, saga.StateExecuting, nil); err != nil {
			return nil, err
		}
	}
	res, err := e.runner.RunForward(ctx, manifest, tc)
	if err != nil {
		errBytes, _ := json.Marshal(map[string]any{"error": err.Error()})
		_ = e.coord.TransitionStep(ctx, step.RunID, step.StepSeq, saga.StateFailed, errBytes)
		return nil, err
	}
	outBytes, _ := json.Marshal(res.Extracted)
	if err := e.coord.TransitionStep(ctx, step.RunID, step.StepSeq, saga.StateCommitted, outBytes); err != nil {
		return nil, err
	}
	return &CallResult{
		RunID:     step.RunID,
		StepSeq:   step.StepSeq,
		State:     saga.StateCommitted,
		Extracted: res.Extracted,
	}, nil
}

// RollbackRun unwinds a live run in strict reverse step_seq order.
func (e *Executor) RollbackRun(ctx context.Context, runID string) (*RollbackRunResponse, error) {
	plan, err := e.coord.BuildRollbackPlan(ctx, runID)
	if err != nil {
		return nil, err
	}
	now := e.nowFn()
	resp := &RollbackRunResponse{RunID: runID, Status: string(saga.RunCompensated)}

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

		case saga.ActionCompensate:
			var step *ledger.Step
			var snap *ledger.PreSnapshot
			if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
				var txErr error
				step, txErr = tx.GetStep(ctx, runID, action.StepSeq)
				if txErr != nil {
					return txErr
				}
				snap, _ = tx.GetPreSnapshot(ctx, runID, action.StepSeq)
				return nil
			}); err != nil {
				return nil, err
			}
			manifest := e.manifests[action.ToolName]
			if err := e.coord.AcquireLease(ctx, runID, action.StepSeq, e.workerID, e.leaseTTL); err != nil {
				return nil, err
			}
			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensating, step.OutputJSON); err != nil {
				_ = e.coord.ReleaseLease(context.WithoutCancel(ctx), runID, action.StepSeq, e.workerID)
				return nil, err
			}

			var input, pre, fwd map[string]any
			_ = json.Unmarshal(step.InputJSON, &input)
			if snap != nil {
				_ = json.Unmarshal(snap.PayloadJSON, &pre)
			}
			_ = json.Unmarshal(step.OutputJSON, &fwd)
			tc := runner.TemplateContext{
				Input:     input,
				Preflight: pre,
				Forward:   fwd,
				Tx: runner.TxMeta{
					RunID:                    step.RunID,
					StepID:                   step.ID,
					StepSeq:                  step.StepSeq,
					ForwardIdempotencyKey:    step.ForwardIdempotencyKey,
					CompensateIdempotencyKey: step.CompensateIdempotencyKey,
				},
			}

			compRes, compErr := e.runner.RunCompensate(ctx, manifest, tc)
			_ = e.coord.ReleaseLease(context.WithoutCancel(ctx), runID, action.StepSeq, e.workerID)
			if compErr != nil {
				dlqReason := "compensation_failed"
				if errors.Is(compErr, runner.ErrDriftDetected) {
					dlqReason = "drift_detected"
				}
				errJSON, _ := json.Marshal(map[string]any{"error": compErr.Error()})
				if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
					return tx.CreateDLQEntry(ctx, &ledger.DLQEntry{
						ID:                fmt.Sprintf("%s:%d:dlq", runID, action.StepSeq),
						RunID:             runID,
						StepSeq:           action.StepSeq,
						Reason:            dlqReason,
						ExpectedStateJSON: step.OutputJSON,
						ErrorDetail:       compErr.Error(),
						CreatedAt:         now,
					})
				}); err != nil {
					return nil, err
				}
				_ = e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensationFailedDLQ, errJSON)
				resp.DlqCount++
				resp.Status = string(saga.RunPartiallyCompensated)
				continue
			}
			outBytes, _ := json.Marshal(compRes.Extracted)
			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensated, outBytes); err != nil {
				return nil, err
			}

		case saga.ActionSkipWithWarning:
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("step %d (%s): %s", action.StepSeq, action.ToolName, action.Warning))
			resp.Status = string(saga.RunPartiallyCompensated)
			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensationSkipped, nil); err != nil {
				return nil, err
			}
		case saga.ActionSkip:
			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensationSkipped, nil); err != nil {
				return nil, err
			}
		}
	}

	_ = e.store.WithTx(ctx, func(tx ledger.Tx) error {
		return tx.UpdateRunStatus(ctx, runID, resp.Status, now)
	})
	return resp, nil
}

// ReapExpiredLeases finds crashed EXECUTING/COMPENSATING steps with expired leases
// and safely retries them using their deterministic idempotency keys.
func (e *Executor) ReapExpiredLeases(ctx context.Context) error {
	expired, err := e.coord.FindExpiredLeases(ctx, []saga.StepState{saga.StateExecuting, saga.StateCompensating}, 10)
	if err != nil {
		return err
	}
	for _, s := range expired {
		manifest, ok := e.manifests[s.ToolName]
		if !ok {
			continue
		}
		var input, pre map[string]any
		_ = json.Unmarshal(s.InputJSON, &input)
		var snap *ledger.PreSnapshot
		_ = e.store.WithTx(ctx, func(tx ledger.Tx) error {
			snap, _ = tx.GetPreSnapshot(ctx, s.RunID, s.StepSeq)
			return nil
		})
		if snap != nil {
			_ = json.Unmarshal(snap.PayloadJSON, &pre)
		}
		tc := runner.TemplateContext{
			Input:     input,
			Preflight: pre,
			Tx: runner.TxMeta{
				RunID:                    s.RunID,
				StepID:                   s.ID,
				StepSeq:                  s.StepSeq,
				ForwardIdempotencyKey:    s.ForwardIdempotencyKey,
				CompensateIdempotencyKey: s.CompensateIdempotencyKey,
			},
		}
		if saga.StepState(s.State) == saga.StateExecuting {
			_, _ = e.executeForwardWithLease(ctx, manifest, s, tc)
		}
	}
	return nil
}

func (e *Executor) ensureRunAndNextSeq(ctx context.Context, runID string) (int, error) {
	var nextSeq int
	err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
		_, err := tx.GetRun(ctx, runID)
		if errors.Is(err, ledger.ErrNotFound) {
			now := e.nowFn()
			if err := tx.CreateRun(ctx, &ledger.Run{
				RunID:         runID,
				Status:        string(saga.RunRunning),
				Mode:          "live",
				PolicyVersion: e.policyEng.PolicyVersion(),
				OnFailure:     "auto_rollback",
				CreatedAt:     now,
				UpdatedAt:     now,
			}); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		steps, err := tx.ListSteps(ctx, runID)
		if err != nil {
			return err
		}
		nextSeq = len(steps) + 1
		return nil
	})
	return nextSeq, err
}

func parseRecallWindow(raw string) time.Duration {
	if raw == "" {
		return 30 * time.Second
	}
	if strings.HasSuffix(raw, "s") {
		if n, err := strconv.Atoi(strings.TrimSuffix(raw, "s")); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	if strings.HasSuffix(raw, "m") {
		if n, err := strconv.Atoi(strings.TrimSuffix(raw, "m")); err == nil && n > 0 {
			return time.Duration(n) * time.Minute
		}
	}
	return 30 * time.Second
}
