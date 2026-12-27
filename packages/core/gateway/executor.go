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

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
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
	// ErrIdempotencyConflict is returned when a client_call_key is reused with different tool/arguments.
	ErrIdempotencyConflict = errors.New("IDEMPOTENCY_CONFLICT")
)

const (
	defaultMaxCompAttempts = 3
	defaultGateTimeout     = 15 * time.Minute
)

// GateError carries structured metadata for JSON-RPC -32003 responses.
type GateError struct {
	RunID     string `json:"run_id"`
	StepSeq   int    `json:"step_seq"`
	ToolName  string `json:"tool_name"`
	Reason    string `json:"reason"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

func (e *GateError) Error() string {
	return fmt.Sprintf("AWAITING_GATE: %s:%d (%s): %s", e.RunID, e.StepSeq, e.ToolName, e.Reason)
}

func (e *GateError) Unwrap() error { return ErrAwaitingGate }

// OutcomeUnknownError carries structured metadata for JSON-RPC -32008 responses.
type OutcomeUnknownError struct {
	RunID   string `json:"run_id"`
	StepSeq int    `json:"step_seq"`
	State   string `json:"state"`
	Detail  string `json:"detail"`
}

func (e *OutcomeUnknownError) Error() string {
	return fmt.Sprintf("OUTCOME_UNKNOWN: %s:%d (%s): %s", e.RunID, e.StepSeq, e.State, e.Detail)
}

// CallRequest represents a normalized agent tool call entering the gateway.
type CallRequest struct {
	RunID         string
	AgentID       string
	ToolName      string
	ClientCallKey string
	Input         map[string]any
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
// queueing, commit-gate pauses, reverse-order rollback, reconciliation, and
// expired-lease reaping.
type Executor struct {
	store       ledger.LedgerStore
	coord       *saga.Coordinator
	policyEng   *policy.Engine
	runner      *runner.Runner
	gateSvc     *gate.Service
	manifests   map[string]*ocs.Manifest
	workerID    string
	leaseTTL    time.Duration
	nowFn       func() time.Time
	metrics     *Metrics
	auditAnchor audit.AuditAnchor
	anchorKey   []byte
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
		workerID:  GenerateWorkerID(),
		leaseTTL:  30 * time.Second,
		nowFn:     func() time.Time { return time.Now().UTC() },
	}
	if gateSvc != nil {
		gateSvc.OnApproved = e.executeApprovedStep
		gateSvc.OnAutoRollback = func(ctx context.Context, runID, operatorID, reason string) error {
			_, err := e.RollbackRun(ctx, runID, operatorID, reason)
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

// WithWorkerID overrides the unique per-instance worker ID used for step leases.
func (e *Executor) WithWorkerID(id string) *Executor {
	if strings.TrimSpace(id) != "" {
		e.workerID = strings.TrimSpace(id)
	}
	return e
}

// WithMetrics attaches a Prometheus text-format Metrics registry to the executor.
func (e *Executor) WithMetrics(m *Metrics) *Executor {
	e.metrics = m
	return e
}

// WithAuditAnchor attaches an off-server AuditAnchor sink that receives signed
// checkpoints whenever a run transitions to a terminal status.
func (e *Executor) WithAuditAnchor(a audit.AuditAnchor, signingKey []byte) *Executor {
	e.auditAnchor = a
	if len(signingKey) > 0 {
		cp := make([]byte, len(signingKey))
		copy(cp, signingKey)
		e.anchorKey = cp
	}
	return e
}

func (e *Executor) emitAnchor(ctx context.Context, runID string, finalStatus saga.RunStatus) {
	if e.auditAnchor == nil || len(e.anchorKey) < audit.MinSigningKeyBytes {
		return
	}
	if !saga.IsTerminalRunStatus(finalStatus) {
		return
	}
	var events []*ledger.AuditEvent
	_ = e.store.WithTx(ctx, func(tx ledger.Tx) error {
		var err error
		events, err = tx.ListAuditEvents(ctx, runID)
		return err
	})
	headHash := ""
	finalSeq := len(events)
	if len(events) > 0 {
		headHash = events[len(events)-1].EventHash
	}
	cp, err := audit.BuildCheckpoint(e.anchorKey, runID, string(finalStatus), finalSeq, headHash, e.nowFn())
	if err != nil {
		return
	}
	_ = e.auditAnchor.Anchor(ctx, cp)
}

// ExecuteToolCall runs one agent tool call through fence checks, agent binding,
// atomic step_seq allocation, policy evaluation, preflight, and routing.
func (e *Executor) ExecuteToolCall(ctx context.Context, req CallRequest) (*CallResult, error) {
	if req.RunID == "" {
		return nil, errors.New("gateway: run_id must not be empty")
	}

	inputJSON, _ := json.Marshal(req.Input)
	dec := e.policyEng.Evaluate(policy.EvalRequest{
		ToolName: req.ToolName,
		Mode:     "live",
		Input:    req.Input,
	})

	rev := dec.Reversibility
	if rev == "" {
		rev = "unknown"
	}

	step, existing, err := e.ensureRunCheckFenceAndRegisterStep(ctx, req.RunID, req.AgentID, req.ToolName, rev, req.ClientCallKey, inputJSON)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return replayExistingStep(existing)
	}
	stepSeq := step.StepSeq

	if len(dec.CumulativeLimits) > 0 && dec.Action != policy.ActionDeny {
		limAction, limReason, limErr := e.evaluateCumulativeLimits(ctx, req.RunID, stepSeq, req.ToolName, req.Input, dec.CumulativeLimits)
		if limErr != nil {
			return nil, limErr
		}
		if limAction != "" {
			dec.Action = limAction
			dec.RuleID = "policy.cumulative_limit"
			dec.Reason = limReason
		}
	}

	if dec.Action == policy.ActionDeny {
		denyPayload, _ := json.Marshal(map[string]any{"rule_id": dec.RuleID, "reason": dec.Reason})
		if err := e.coord.TransitionStep(ctx, req.RunID, stepSeq, saga.StateDenied, denyPayload); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %s (%s)", ErrPolicyDenied, dec.RuleID, dec.Reason)
	}

	manifest := dec.Manifest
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

	// Execute preflight snapshot when manifest declares a pre-forward preflight.
	// Post-forward transaction-scoped probes (referencing .forward.) run during
	// compensation / reconciliation instead of before forward output exists.
	if manifest.Spec.Preflight != nil && !preflightNeedsForwardOutput(manifest.Spec.Preflight) {
		if err := e.coord.TransitionStep(ctx, req.RunID, stepSeq, saga.StatePreSnapshot, nil); err != nil {
			return nil, err
		}
		pre, err := e.runner.RunPreflight(ctx, manifest, tc)
		if err != nil {
			errBytes, _ := json.Marshal(map[string]any{
				"error":                 err.Error(),
				"proven_non_dispatched": true,
			})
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
		expiresAt := e.nowFn().Add(parseGateTimeout(manifest))
		if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
			run, txErr := tx.GetRun(ctx, req.RunID)
			if txErr != nil {
				return txErr
			}
			if saga.IsFencedRunStatus(saga.RunStatus(run.Status)) {
				return fmt.Errorf("%w: run %s is in status %s", saga.ErrRunFenced, req.RunID, run.Status)
			}
			if err := e.coord.TransitionStepTx(ctx, tx, req.RunID, stepSeq, saga.StateAwaitingGate, gateBytes); err != nil {
				return err
			}
			return tx.SetStepGateExpiry(ctx, req.RunID, stepSeq, &expiresAt, e.nowFn())
		}); err != nil {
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
			RunID:     req.RunID,
			StepSeq:   stepSeq,
			ToolName:  req.ToolName,
			Reason:    dec.Reason,
			ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
		}

	case policy.ActionDelayOutbox:
		window := parseRecallWindow(manifest.Spec.RecallWindow)
		now := e.nowFn()
		if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
			run, txErr := tx.GetRun(ctx, req.RunID)
			if txErr != nil {
				return txErr
			}
			if saga.IsFencedRunStatus(saga.RunStatus(run.Status)) {
				return fmt.Errorf("%w: run %s is in status %s", saga.ErrRunFenced, req.RunID, run.Status)
			}
			if err := e.coord.TransitionStepTx(ctx, tx, req.RunID, stepSeq, saga.StateOutboxHeld, nil); err != nil {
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

func (e *Executor) evaluateCumulativeLimits(ctx context.Context, runID string, currentSeq int, toolName string, input map[string]any, limits []policy.CumulativeLimit) (policy.Action, string, error) {
	activeStates := map[string]bool{
		string(saga.StateCommitted):    true,
		string(saga.StateExecuting):    true,
		string(saga.StateAwaitingGate): true,
		string(saga.StateOutboxHeld):   true,
		string(saga.StateUnknown):      true,
	}
	now := e.nowFn()
	var triggered policy.Action
	var triggeredReason string
	err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
		for _, lim := range limits {
			currVal, ok := numericField(input, lim.Field)
			if !ok {
				continue
			}
			var cutoff time.Time
			if lim.Window != "" {
				if d, err := time.ParseDuration(lim.Window); err == nil && d > 0 {
					cutoff = now.Add(-d)
				}
			}
			var sum float64
			switch lim.Scope {
			case "run":
				steps, err := tx.ListSteps(ctx, runID)
				if err != nil {
					return err
				}
				for _, s := range steps {
					if s.StepSeq == currentSeq || s.ToolName != toolName || !activeStates[s.State] {
						continue
					}
					if !cutoff.IsZero() && s.CreatedAt.Before(cutoff) {
						continue
					}
					var prevIn map[string]any
					if json.Unmarshal(s.InputJSON, &prevIn) == nil {
						if v, vok := numericField(prevIn, lim.Field); vok {
							sum += v
						}
					}
				}
			case "entity":
				groupVal := fmt.Sprint(input[lim.GroupByField])
				runs, err := tx.ListRuns(ctx, 500)
				if err != nil {
					return err
				}
				for _, r := range runs {
					steps, err := tx.ListSteps(ctx, r.RunID)
					if err != nil {
						return err
					}
					for _, s := range steps {
						if (r.RunID == runID && s.StepSeq == currentSeq) || s.ToolName != toolName || !activeStates[s.State] {
							continue
						}
						if !cutoff.IsZero() && s.CreatedAt.Before(cutoff) {
							continue
						}
						var prevIn map[string]any
						if json.Unmarshal(s.InputJSON, &prevIn) == nil {
							if fmt.Sprint(prevIn[lim.GroupByField]) != groupVal {
								continue
							}
							if v, vok := numericField(prevIn, lim.Field); vok {
								sum += v
							}
						}
					}
				}
			}
			if sum+currVal > lim.MaxTotal {
				reason := fmt.Sprintf("cumulativeLimit exceeded for %s: %.2f + %.2f > %.2f (scope=%s)", lim.Field, sum, currVal, lim.MaxTotal, lim.Scope)
				if lim.Action == policy.ActionDeny {
					triggered = policy.ActionDeny
					triggeredReason = reason
					return nil
				}
				if triggered == "" {
					triggered = policy.ActionGateApproval
					triggeredReason = reason
				}
			}
		}
		return nil
	})
	return triggered, triggeredReason, err
}

func numericField(m map[string]any, key string) (float64, bool) {
	if m == nil {
		return 0, false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func preflightNeedsForwardOutput(op *ocs.Operation) bool {
	return len(referencedForwardKeys(op)) > 0
}

func referencedForwardKeys(op *ocs.Operation) []string {
	if op == nil {
		return nil
	}
	sources := []string{op.URL, op.BodyTemplate}
	sources = append(sources, op.Params...)
	for _, v := range op.Headers {
		sources = append(sources, v)
	}
	seen := make(map[string]bool)
	var keys []string
	for _, src := range sources {
		rest := src
		for {
			idx := strings.Index(rest, ".forward.")
			if idx < 0 {
				break
			}
			rest = rest[idx+len(".forward."):]
			end := 0
			for end < len(rest) {
				c := rest[end]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
					end++
					continue
				}
				break
			}
			if end > 0 {
				k := rest[:end]
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
				rest = rest[end:]
			}
		}
	}
	return keys
}

func hasRequiredForwardKeys(op *ocs.Operation, fwd map[string]any) bool {
	if len(fwd) == 0 {
		return false
	}
	for _, k := range referencedForwardKeys(op) {
		v, ok := fwd[k]
		if !ok || v == nil {
			return false
		}
		if s, isStr := v.(string); isStr && s == "" {
			return false
		}
	}
	return true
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
	// Re-verify pre-snapshot before executing an approved step to catch drift while gated.
	if manifest.Spec.Preflight != nil && !preflightNeedsForwardOutput(manifest.Spec.Preflight) && len(pre) > 0 {
		currPre, preErr := e.runner.RunPreflight(ctx, manifest, tc)
		if preErr != nil {
			driftPayload, _ := json.Marshal(map[string]any{
				"error":                 preErr.Error(),
				"reason":                "pre_snapshot_recheck_failed",
				"proven_non_dispatched": true,
			})
			_ = e.coord.TransitionStep(context.WithoutCancel(ctx), runID, stepSeq, saga.StateFailed, driftPayload)
			return fmt.Errorf("%w: pre-snapshot recheck failed: %v", runner.ErrDriftDetected, preErr)
		}
		origCanon, _ := json.Marshal(pre)
		currCanon, _ := json.Marshal(currPre.Extracted)
		if string(origCanon) != string(currCanon) {
			driftPayload, _ := json.Marshal(map[string]any{
				"reason":                "pre_snapshot_drifted_while_gated",
				"proven_non_dispatched": true,
			})
			_ = e.coord.TransitionStep(context.WithoutCancel(ctx), runID, stepSeq, saga.StateFailed, driftPayload)
			return fmt.Errorf("%w: pre_snapshot_drifted_while_gated", runner.ErrDriftDetected)
		}
	}
	_, err := e.executeForwardWithLease(ctx, manifest, step, tc)
	return err
}

func (e *Executor) executeForwardWithLease(ctx context.Context, manifest *ocs.Manifest, step *ledger.Step, tc runner.TemplateContext) (*CallResult, error) {
	now := e.nowFn()
	if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
		run, txErr := tx.GetRun(ctx, step.RunID)
		if txErr != nil {
			return txErr
		}
		if saga.IsFencedRunStatus(saga.RunStatus(run.Status)) {
			return fmt.Errorf("%w: run %s is in status %s", saga.ErrRunFenced, step.RunID, run.Status)
		}
		if err := tx.AcquireStepLease(ctx, step.RunID, step.StepSeq, e.workerID, now, now.Add(e.leaseTTL)); err != nil {
			return err
		}
		current, txErr := tx.GetStep(ctx, step.RunID, step.StepSeq)
		if txErr != nil {
			return txErr
		}
		if saga.StepState(current.State) != saga.StateExecuting {
			return e.coord.TransitionStepTx(ctx, tx, step.RunID, step.StepSeq, saga.StateExecuting, nil)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	defer func() { _ = e.coord.ReleaseLease(context.WithoutCancel(ctx), step.RunID, step.StepSeq, e.workerID) }()

	start := e.nowFn()
	res, err := e.runner.RunForward(ctx, manifest, tc)
	elapsed := e.nowFn().Sub(start)
	persistCtx := context.WithoutCancel(ctx)
	if err != nil {
		if !runner.IsProvenNonDispatchedError(err) {
			errBytes, _ := json.Marshal(map[string]any{"error": err.Error()})
			_ = e.coord.TransitionStep(persistCtx, step.RunID, step.StepSeq, saga.StateUnknown, errBytes)
			e.metrics.RecordStep(step.ToolName, string(saga.StateUnknown), elapsed)
			return nil, err
		}
		errBytes, _ := json.Marshal(map[string]any{
			"error":                 err.Error(),
			"proven_non_dispatched": true,
		})
		_ = e.coord.TransitionStep(persistCtx, step.RunID, step.StepSeq, saga.StateFailed, errBytes)
		e.metrics.RecordStep(step.ToolName, string(saga.StateFailed), elapsed)
		return nil, err
	}
	outBytes, _ := json.Marshal(res.Extracted)
	if err := e.coord.TransitionStep(persistCtx, step.RunID, step.StepSeq, saga.StateCommitted, outBytes); err != nil {
		return nil, err
	}
	e.metrics.RecordStep(step.ToolName, string(saga.StateCommitted), elapsed)
	return &CallResult{
		RunID:     step.RunID,
		StepSeq:   step.StepSeq,
		State:     saga.StateCommitted,
		Extracted: res.Extracted,
	}, nil
}

// ReconcileUnknownStep probes the target system to resolve an UNKNOWN (or indeterminate
// EXECUTING/FAILED) step into COMMITTED, FAILED (proven non-dispatched), or
// COMPENSATION_FAILED_DLQ if the outcome remains ambiguous.
func (e *Executor) ReconcileUnknownStep(ctx context.Context, runID string, stepSeq int) (saga.StepState, error) {
	var step *ledger.Step
	var snap *ledger.PreSnapshot
	if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
		var txErr error
		step, txErr = tx.GetStep(ctx, runID, stepSeq)
		if txErr != nil {
			return txErr
		}
		snap, _ = tx.GetPreSnapshot(ctx, runID, stepSeq)
		if saga.StepState(step.State) != saga.StateUnknown {
			if err := e.coord.TransitionStepTx(ctx, tx, runID, stepSeq, saga.StateUnknown, step.OutputJSON); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return "", err
	}

	manifest, ok := e.manifests[step.ToolName]
	if !ok || manifest.Spec.Preflight == nil {
		return saga.StateCompensationFailedDLQ, e.routeUnknownToDLQ(ctx, step, "cannot reconcile unknown step without preflight probe")
	}

	var input, pre, fwd map[string]any
	_ = json.Unmarshal(step.InputJSON, &input)
	if snap != nil {
		_ = json.Unmarshal(snap.PayloadJSON, &pre)
	}
	_ = json.Unmarshal(step.OutputJSON, &fwd)

	// Post-forward probes require all referenced .forward.<key> fields to be present.
	if preflightNeedsForwardOutput(manifest.Spec.Preflight) && !hasRequiredForwardKeys(manifest.Spec.Preflight, fwd) {
		return saga.StateCompensationFailedDLQ, e.routeUnknownToDLQ(ctx, step, "unknown step lacks forward identifier for reconciliation")
	}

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

	probeRes, probeErr := e.runner.RunPreflight(ctx, manifest, tc)
	if probeErr != nil {
		// Only an explicit HTTP 404 from a transaction-scoped lookup proves non-existence.
		// Never treat template, network, or generic errors as proof of non-dispatch.
		if preflightNeedsForwardOutput(manifest.Spec.Preflight) && strings.Contains(probeErr.Error(), "http 404 ") {
			errBytes, _ := json.Marshal(map[string]any{
				"reconciled":            true,
				"proven_non_dispatched": true,
				"probe_error":           probeErr.Error(),
			})
			if err := e.coord.TransitionStep(ctx, runID, stepSeq, saga.StateFailed, errBytes); err != nil {
				return "", err
			}
			return saga.StateFailed, nil
		}
		return saga.StateCompensationFailedDLQ, e.routeUnknownToDLQ(ctx, step, fmt.Sprintf("reconciliation probe failed: %v", probeErr))
	}

	// If the probe returns an explicit applied/exists flag, trust it.
	if applied, ok := probeRes.Extracted["applied"].(bool); ok {
		if applied {
			outBytes, _ := json.Marshal(probeRes.Extracted)
			if err := e.coord.TransitionStep(ctx, runID, stepSeq, saga.StateCommitted, outBytes); err != nil {
				return "", err
			}
			e.metrics.RecordReconcile("COMMITTED")
			return saga.StateCommitted, nil
		}
		errBytes, _ := json.Marshal(map[string]any{
			"reconciled":            true,
			"proven_non_dispatched": true,
		})
		if err := e.coord.TransitionStep(ctx, runID, stepSeq, saga.StateFailed, errBytes); err != nil {
			return "", err
		}
		e.metrics.RecordReconcile("FAILED")
		return saga.StateFailed, nil
	}

	// Otherwise, if a transaction-scoped probe succeeded, the effect exists on the target.
	if preflightNeedsForwardOutput(manifest.Spec.Preflight) && len(probeRes.Extracted) > 0 {
		merged := make(map[string]any, len(fwd)+len(probeRes.Extracted))
		for k, v := range fwd {
			merged[k] = v
		}
		for k, v := range probeRes.Extracted {
			merged[k] = v
		}
		outBytes, _ := json.Marshal(merged)
		if err := e.coord.TransitionStep(ctx, runID, stepSeq, saga.StateCommitted, outBytes); err != nil {
			return "", err
		}
		return saga.StateCommitted, nil
	}

	return saga.StateCompensationFailedDLQ, e.routeUnknownToDLQ(ctx, step, "reconciliation probe result was ambiguous")
}

func (e *Executor) routeUnknownToDLQ(ctx context.Context, step *ledger.Step, detail string) error {
	now := e.nowFn()
	errJSON, _ := json.Marshal(map[string]any{"error": detail})
	e.metrics.RecordDLQ("unknown_outcome_unresolved")
	return e.store.WithTx(ctx, func(tx ledger.Tx) error {
		dlqID := fmt.Sprintf("%s:%d:dlq", step.RunID, step.StepSeq)
		if _, err := tx.GetDLQEntry(ctx, dlqID); errors.Is(err, ledger.ErrNotFound) {
			if err := tx.CreateDLQEntry(ctx, &ledger.DLQEntry{
				ID:                dlqID,
				RunID:             step.RunID,
				StepSeq:           step.StepSeq,
				Reason:            "unknown_outcome_unresolved",
				ExpectedStateJSON: step.OutputJSON,
				ErrorDetail:       detail,
				CreatedAt:         now,
			}); err != nil {
				return err
			}
		}
		return e.coord.TransitionStepTx(ctx, tx, step.RunID, step.StepSeq, saga.StateCompensationFailedDLQ, errJSON)
	})
}

// RollbackRun atomically fences the run in ROLLING_BACK, unwinds every step in
// strict reverse step_seq order using an exhaustive plan, and only reports
// COMPENSATED when zero residual effects remain.
func (e *Executor) RollbackRun(ctx context.Context, runID, operatorID, reason string) (*RollbackRunResponse, error) {
	if strings.TrimSpace(operatorID) == "" {
		return nil, saga.ErrOperatorIDRequired
	}
	fencePayload, _ := json.Marshal(map[string]any{
		"operator_id": operatorID,
		"reason":      reason,
	})

	var alreadyTerminalStatus string
	if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
		run, err := tx.GetRun(ctx, runID)
		if err != nil {
			return err
		}
		if saga.IsTerminalRunStatus(saga.RunStatus(run.Status)) {
			alreadyTerminalStatus = run.Status
			return nil
		}
		if saga.RunStatus(run.Status) != saga.RunRollingBack {
			return e.coord.UpdateRunStatusTx(ctx, tx, runID, saga.RunRollingBack, fencePayload)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if alreadyTerminalStatus != "" {
		_, dlqCount, _ := e.computeFinalRollbackStatus(ctx, runID)
		return &RollbackRunResponse{
			RunID:    runID,
			Status:   alreadyTerminalStatus,
			DlqCount: clampInt32(dlqCount),
		}, nil
	}

	plan, err := e.coord.BuildRollbackPlan(ctx, runID)
	if err != nil {
		return nil, err
	}

	now := e.nowFn()
	resp := &RollbackRunResponse{RunID: runID}

	for _, action := range plan {
		switch action.Action {
		case saga.ActionAbortPending, saga.ActionAbortPreSnapshot:
			abortPayload, _ := json.Marshal(map[string]any{
				"operator_id":           operatorID,
				"reason":                "run_rolling_back",
				"proven_non_dispatched": true,
			})
			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateFailed, abortPayload); err != nil {
				return nil, err
			}

		case saga.ActionRejectGate:
			rejectPayload, _ := json.Marshal(map[string]any{
				"operator_id": operatorID,
				"reason":      "run_rolling_back",
				"decision":    "reject",
			})
			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateRejected, rejectPayload); err != nil {
				return nil, err
			}

		case saga.ActionCancelOutbox:
			if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
				if _, err := tx.CancelRunOutbox(ctx, runID, now); err != nil {
					return err
				}
				return e.coord.TransitionStepTx(ctx, tx, runID, action.StepSeq, saga.StateCancelledInOutbox, fencePayload)
			}); err != nil {
				return nil, err
			}

		case saga.ActionReconcileUnknown:
			if action.State == saga.StateExecuting && !e.waitForStepLeaseRelease(ctx, runID, action.StepSeq, 500*time.Millisecond) {
				// Another worker still holds an active execution lease; do not reconcile prematurely.
				continue
			}
			resolvedState, recErr := e.ReconcileUnknownStep(ctx, runID, action.StepSeq)
			if recErr != nil {
				resp.DlqCount++
				continue
			}
			switch resolvedState {
			case saga.StateCommitted:
				switch action.Reversibility {
				case "reversible":
					if err := e.compensateStep(ctx, runID, action.StepSeq, action.ToolName, operatorID, resp); err != nil {
						return nil, err
					}
				case "irreversible":
					resp.Warnings = append(resp.Warnings, fmt.Sprintf("step %d (%s): %s", action.StepSeq, action.ToolName, saga.WarningUnreversibleExposure))
					if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensationSkipped, nil); err != nil {
						return nil, err
					}
				default:
					if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensationSkipped, nil); err != nil {
						return nil, err
					}
				}
			case saga.StateCompensationFailedDLQ:
				resp.DlqCount++
			}

		case saga.ActionCompensate, saga.ActionRetryCompensate:
			if err := e.compensateStep(ctx, runID, action.StepSeq, action.ToolName, operatorID, resp); err != nil {
				return nil, err
			}

		case saga.ActionSkipWithWarning:
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("step %d (%s): %s", action.StepSeq, action.ToolName, action.Warning))
			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensationSkipped, nil); err != nil {
				return nil, err
			}

		case saga.ActionSkip:
			if err := e.coord.TransitionStep(ctx, runID, action.StepSeq, saga.StateCompensationSkipped, nil); err != nil {
				return nil, err
			}
		}
	}

	// Hard run-status invariant: re-read every step in the run and set COMPENSATED
	// ONLY when zero residual effects or unresolved states remain.
	finalStatus, dlqCount, err := e.computeFinalRollbackStatus(ctx, runID)
	if err != nil {
		return nil, err
	}
	resp.Status = string(finalStatus)
	resp.DlqCount = clampInt32(dlqCount)
	if finalStatus != saga.RunCompensated || dlqCount > 0 || len(resp.Warnings) > 0 {
		if lo := e.buildRollbackLeftovers(ctx, runID); lo != nil && !lo.IsEmpty() {
			resp.Leftovers = lo
		}
	}

	finalPayload, _ := json.Marshal(map[string]any{
		"operator_id": operatorID,
		"reason":      reason,
		"dlq_count":   dlqCount,
	})
	if err := e.coord.UpdateRunStatus(ctx, runID, finalStatus, finalPayload); err != nil {
		return nil, err
	}
	e.metrics.RecordRollback(string(finalStatus))
	e.emitAnchor(ctx, runID, finalStatus)
	return resp, nil
}

func (e *Executor) waitForStepLeaseRelease(ctx context.Context, runID string, stepSeq int, maxWait time.Duration) bool {
	deadline := time.Now().Add(maxWait)
	for {
		var leaseLive bool
		err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
			step, txErr := tx.GetStep(ctx, runID, stepSeq)
			if txErr != nil {
				return txErr
			}
			if step.LeaseOwner != "" && step.LeaseExpiresAt != nil && step.LeaseExpiresAt.After(e.nowFn()) {
				leaseLive = true
			}
			return nil
		})
		if err != nil {
			return false
		}
		if !leaseLive {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
}

func (e *Executor) compensateStep(ctx context.Context, runID string, stepSeq int, toolName, operatorID string, resp *RollbackRunResponse) error {
	var step *ledger.Step
	var snap *ledger.PreSnapshot
	if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
		var txErr error
		step, txErr = tx.GetStep(ctx, runID, stepSeq)
		if txErr != nil {
			return txErr
		}
		snap, _ = tx.GetPreSnapshot(ctx, runID, stepSeq)
		return nil
	}); err != nil {
		return err
	}

	manifest, ok := e.manifests[toolName]
	if !ok {
		return e.recordCompensationDLQ(ctx, step, "missing_manifest", fmt.Sprintf("missing manifest %s", toolName))
	}

	now := e.nowFn()
	if err := e.coord.AcquireLease(ctx, runID, stepSeq, e.workerID, e.leaseTTL); err != nil {
		return err
	}
	defer func() { _ = e.coord.ReleaseLease(context.WithoutCancel(ctx), runID, stepSeq, e.workerID) }()

	if err := e.coord.TransitionStep(ctx, runID, stepSeq, saga.StateCompensating, step.OutputJSON); err != nil {
		return err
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
	persistCtx := context.WithoutCancel(ctx)
	if compErr != nil {
		dlqReason := "compensation_failed"
		switch {
		case errors.Is(compErr, runner.ErrDriftDetected):
			dlqReason = "drift_detected"
		case errors.Is(compErr, runner.ErrPermissionDenied):
			dlqReason = "UNDO_PERMISSION_DENIED"
		}
		if err := e.recordCompensationDLQ(persistCtx, step, dlqReason, compErr.Error()); err != nil {
			return err
		}
		if resp != nil {
			resp.DlqCount++
		}
		return nil
	}

	outMap := make(map[string]any, len(compRes.Extracted)+1)
	for k, v := range compRes.Extracted {
		outMap[k] = v
	}
	if operatorID != "" {
		outMap["operator_id"] = operatorID
	}
	_ = now
	outBytes, _ := json.Marshal(outMap)
	return e.coord.TransitionStep(ctx, runID, stepSeq, saga.StateCompensated, outBytes)
}

func (e *Executor) recordCompensationDLQ(ctx context.Context, step *ledger.Step, dlqReason, errDetail string) error {
	now := e.nowFn()
	errJSON, _ := json.Marshal(map[string]any{"error": errDetail, "reason": dlqReason})
	e.metrics.RecordDLQ(dlqReason)
	return e.store.WithTx(ctx, func(tx ledger.Tx) error {
		dlqID := fmt.Sprintf("%s:%d:dlq", step.RunID, step.StepSeq)
		if _, err := tx.GetDLQEntry(ctx, dlqID); errors.Is(err, ledger.ErrNotFound) {
			if err := tx.CreateDLQEntry(ctx, &ledger.DLQEntry{
				ID:                dlqID,
				RunID:             step.RunID,
				StepSeq:           step.StepSeq,
				Reason:            dlqReason,
				ExpectedStateJSON: step.OutputJSON,
				ErrorDetail:       errDetail,
				CreatedAt:         now,
			}); err != nil {
				return err
			}
		}
		return e.coord.TransitionStepTx(ctx, tx, step.RunID, step.StepSeq, saga.StateCompensationFailedDLQ, errJSON)
	})
}

func (e *Executor) computeFinalRollbackStatus(ctx context.Context, runID string) (saga.RunStatus, int, error) {
	var steps []*ledger.Step
	if err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
		var err error
		steps, err = tx.ListSteps(ctx, runID)
		return err
	}); err != nil {
		return "", 0, err
	}
	allClean := true
	dlqCount := 0
	for _, s := range steps {
		switch saga.StepState(s.State) {
		case saga.StateDenied, saga.StateRejected, saga.StateCancelledInOutbox, saga.StateCompensated:
			// Clean terminal state.
		case saga.StateCompensationSkipped:
			if s.Reversibility != "read_only" {
				allClean = false
			}
		case saga.StateFailed:
			if !saga.IsProvenNonDispatched(s.OutputJSON) {
				allClean = false
			}
		case saga.StateCompensationFailedDLQ:
			allClean = false
			dlqCount++
		default:
			allClean = false
		}
	}
	if allClean {
		return saga.RunCompensated, dlqCount, nil
	}
	return saga.RunPartiallyCompensated, dlqCount, nil
}

func (e *Executor) buildRollbackLeftovers(ctx context.Context, runID string) *leftovers.Report {
	var steps []*ledger.Step
	dlqByStep := map[int]*ledger.DLQEntry{}
	_ = e.store.WithTx(ctx, func(tx ledger.Tx) error {
		steps, _ = tx.ListSteps(ctx, runID)
		for _, s := range steps {
			if entry, err := tx.GetDLQEntry(ctx, fmt.Sprintf("%s:%d:dlq", runID, s.StepSeq)); err == nil {
				dlqByStep[s.StepSeq] = entry
			}
		}
		return nil
	})
	rep := &leftovers.Report{Target: runID}
	for _, s := range steps {
		var inputMap map[string]any
		_ = json.Unmarshal(s.InputJSON, &inputMap)
		m := e.manifests[s.ToolName]
		switch saga.StepState(s.State) {
		case saga.StateCompensated:
			rep.Undone = append(rep.Undone, fmt.Sprintf("step %d (%s)", s.StepSeq, s.ToolName))
			if m != nil && len(m.Spec.Leftovers) > 0 {
				rep.SideEffects = append(rep.SideEffects, leftovers.BuildDeclaredSideEffects(m.Spec.Leftovers, inputMap)...)
			}
		case saga.StateCompensationSkipped:
			if s.Reversibility == "irreversible" {
				rep.ResidualDiffs = append(rep.ResidualDiffs, leftovers.ResidualItem{
					Path: fmt.Sprintf("step[%d].%s", s.StepSeq, s.ToolName),
					Want: "COMPENSATED",
					Got:  "COMPENSATION_SKIPPED (irreversible)",
				})
				if m != nil {
					rep.SideEffects = append(rep.SideEffects, leftovers.BuildDeclaredSideEffects(m.Spec.IrreversibleSideEffects, inputMap)...)
					rep.SideEffects = append(rep.SideEffects, leftovers.BuildDeclaredSideEffects(m.Spec.Leftovers, inputMap)...)
				}
			}
		case saga.StateCompensationFailedDLQ, saga.StateExecuting, saga.StateUnknown, saga.StateCommitted:
			got := s.State
			if entry := dlqByStep[s.StepSeq]; entry != nil {
				got = fmt.Sprintf("%s: %s", entry.Reason, entry.ErrorDetail)
				if entry.Reason == "UNDO_PERMISSION_DENIED" && rep.ReasonCode == "" {
					rep.ReasonCode = "UNDO_PERMISSION_DENIED"
				}
			}
			rep.ResidualDiffs = append(rep.ResidualDiffs, leftovers.ResidualItem{
				Path: fmt.Sprintf("step[%d].%s", s.StepSeq, s.ToolName),
				Want: "COMPENSATED",
				Got:  got,
			})
			if m != nil {
				rep.SideEffects = append(rep.SideEffects, leftovers.BuildDeclaredSideEffects(m.Spec.IrreversibleSideEffects, inputMap)...)
				rep.SideEffects = append(rep.SideEffects, leftovers.BuildDeclaredSideEffects(m.Spec.Leftovers, inputMap)...)
			}
		}
	}
	if len(rep.ResidualDiffs) > 0 {
		rep.Recommendations = append(rep.Recommendations, fmt.Sprintf("Inspect DLQ entries for run %s and reconcile residual target state before retrying.", runID))
	}
	return rep
}

// ReapExpiredLeases finds crashed EXECUTING and stuck COMPENSATING steps with
// expired leases, plus overdue AWAITING_GATE steps past gate_expires_at.
func (e *Executor) ReapExpiredLeases(ctx context.Context) error {
	var expiredGates []*ledger.Step
	_ = e.store.WithTx(ctx, func(tx ledger.Tx) error {
		var txErr error
		expiredGates, txErr = tx.ListExpiredGateSteps(ctx, e.nowFn(), 20)
		return txErr
	})
	for _, g := range expiredGates {
		expPayload, _ := json.Marshal(map[string]any{
			"operator_id": e.workerID,
			"reason":      "gate_timeout_expired",
			"decision":    "reject",
		})
		_ = e.coord.TransitionStep(ctx, g.RunID, g.StepSeq, saga.StateRejected, expPayload)
	}

	expired, err := e.coord.FindExpiredLeases(ctx, []saga.StepState{saga.StateExecuting, saga.StateCompensating}, 10)
	if err != nil {
		return err
	}
	for _, s := range expired {
		switch saga.StepState(s.State) {
		case saga.StateExecuting:
			if err := e.coord.AcquireLease(ctx, s.RunID, s.StepSeq, e.workerID, e.leaseTTL); err != nil {
				continue
			}
			_, _ = e.ReconcileUnknownStep(ctx, s.RunID, s.StepSeq)
			_ = e.coord.ReleaseLease(context.WithoutCancel(ctx), s.RunID, s.StepSeq, e.workerID)

		case saga.StateCompensating:
			attempts := readCompAttempts(s.OutputJSON) + 1
			maxAttempts := defaultMaxCompAttempts
			if m, ok := e.manifests[s.ToolName]; ok && m.Spec.RetryPolicy != nil && m.Spec.RetryPolicy.MaxAttempts > 0 {
				maxAttempts = m.Spec.RetryPolicy.MaxAttempts
			}
			if attempts > maxAttempts {
				_ = e.recordCompensationDLQ(ctx, s, "compensation_max_attempts", fmt.Sprintf("stuck in COMPENSATING after %d attempts", attempts-1))
				continue
			}
			updatedOutput := writeCompAttempts(s.OutputJSON, attempts)
			if err := e.coord.TransitionStep(ctx, s.RunID, s.StepSeq, saga.StateCompensating, updatedOutput); err != nil {
				continue
			}
			_ = e.compensateStep(ctx, s.RunID, s.StepSeq, s.ToolName, "reaper", nil)
		}
	}
	return nil
}

func readCompAttempts(raw []byte) int {
	if len(raw) == 0 {
		return 0
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return 0
	}
	if v, ok := m["comp_attempts"].(float64); ok {
		return int(v)
	}
	return 0
}

func writeCompAttempts(raw []byte, attempts int) []byte {
	m := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	m["comp_attempts"] = attempts
	b, _ := json.Marshal(m)
	return b
}

func (e *Executor) ensureRunCheckFenceAndRegisterStep(ctx context.Context, runID, agentID, toolName, reversibility, clientCallKey string, inputJSON []byte) (*ledger.Step, *ledger.Step, error) {
	var step *ledger.Step
	var existing *ledger.Step
	err := e.store.WithTx(ctx, func(tx ledger.Tx) error {
		run, err := tx.GetRun(ctx, runID)
		if errors.Is(err, ledger.ErrNotFound) {
			if err := e.coord.StartRunWithAgentTx(ctx, tx, runID, agentID, "live", e.policyEng.PolicyVersion(), "auto_rollback"); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else {
			if run.AgentID != "" && agentID != "" && run.AgentID != agentID {
				return fmt.Errorf("%w: run %s owned by %s", saga.ErrRunOwnerMismatch, runID, run.AgentID)
			}
			if saga.IsFencedRunStatus(saga.RunStatus(run.Status)) {
				return fmt.Errorf("%w: run %s is in status %s", saga.ErrRunFenced, runID, run.Status)
			}
		}
		if clientCallKey != "" {
			prev, prevErr := tx.GetStepByClientCallKey(ctx, runID, clientCallKey)
			if prevErr == nil {
				if prev.ToolName != toolName || !canonicalJSONEqual(prev.InputJSON, inputJSON) {
					return fmt.Errorf("%w: client_call_key %q reused with different tool or arguments", ErrIdempotencyConflict, clientCallKey)
				}
				existing = prev
				return nil
			}
			if !errors.Is(prevErr, ledger.ErrNotFound) {
				return prevErr
			}
		}
		seq, err := tx.AllocateNextStepSeq(ctx, runID, e.nowFn())
		if err != nil {
			return err
		}
		step, err = e.coord.RegisterStepWithCallKeyTx(ctx, tx, runID, seq, toolName, reversibility, clientCallKey, inputJSON)
		return err
	})
	return step, existing, err
}

func replayExistingStep(step *ledger.Step) (*CallResult, error) {
	switch saga.StepState(step.State) {
	case saga.StateCommitted:
		var extracted map[string]any
		if len(step.OutputJSON) > 0 {
			_ = json.Unmarshal(step.OutputJSON, &extracted)
		}
		return &CallResult{
			RunID:     step.RunID,
			StepSeq:   step.StepSeq,
			State:     saga.StateCommitted,
			Extracted: extracted,
			Message:   "replayed from idempotency key",
		}, nil
	case saga.StateAwaitingGate:
		exp := ""
		if step.GateExpiresAt != nil {
			exp = step.GateExpiresAt.UTC().Format(time.RFC3339)
		}
		return nil, &GateError{
			RunID:     step.RunID,
			StepSeq:   step.StepSeq,
			ToolName:  step.ToolName,
			Reason:    "awaiting operator approval",
			ExpiresAt: exp,
		}
	case saga.StateOutboxHeld:
		return &CallResult{
			RunID:   step.RunID,
			StepSeq: step.StepSeq,
			State:   saga.StateOutboxHeld,
			Message: "replayed held outbox step",
		}, nil
	default:
		return nil, &OutcomeUnknownError{
			RunID:   step.RunID,
			StepSeq: step.StepSeq,
			State:   step.State,
			Detail:  "step with same client_call_key is already in progress or unresolved",
		}
	}
}

func canonicalJSONEqual(a, b []byte) bool {
	var va, vb any
	if len(a) > 0 && json.Unmarshal(a, &va) != nil {
		return string(a) == string(b)
	}
	if len(b) > 0 && json.Unmarshal(b, &vb) != nil {
		return string(a) == string(b)
	}
	ca, _ := json.Marshal(va)
	cb, _ := json.Marshal(vb)
	return string(ca) == string(cb)
}

func parseGateTimeout(m *ocs.Manifest) time.Duration {
	if m != nil && m.Spec.GatePolicy != nil && m.Spec.GatePolicy.Timeout != "" {
		if d, err := time.ParseDuration(m.Spec.GatePolicy.Timeout); err == nil && d > 0 {
			return d
		}
	}
	return defaultGateTimeout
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
