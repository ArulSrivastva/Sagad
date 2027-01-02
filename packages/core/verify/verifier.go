package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Options configures a `sagactl verify` run.
type Options struct {
	Mode             Mode
	events           *eventLog // retries and injected faults, for traces
	ManifestPath     string
	Input            map[string]any
	TargetURL        string
	PostgresDSN      string
	StripeTestKeyEnv string
	DriftHook        string
	GuardSetupHook   string
	CompensationRule string
	// ChainPath is the chain YAML file of chain mode, which holds everything else.
	ChainPath string
	// ChainTrials, if above zero, replaces the fixed chain cases with that many
	// randomized ones, seeded Seed, Seed+1 and so on.
	ChainTrials int
	// Standalone MCP tool-pair mode fields. Exactly one transport:
	// MCPURL (Streamable HTTP) or MCPCmd (stdio, spawned locally).
	MCPURL string
	MCPCmd string
	// MCPEnv holds explicit KEY=VALUE entries for a stdio MCP server;
	// host secrets are never inherited unless MCPInheritEnv is set.
	MCPEnv        []string
	MCPInheritEnv bool
	ActionTool    string
	UndoTool      string
	ProbeTool     string
	// Language-agnostic script mode fields.
	ProbeCmd         string
	ActCmd           string
	UndoCmd          string
	ControlProbeCmd  string
	ConcurrentActCmd string
	IgnoreFields     []string
	SettleMs         int
	Timeout          time.Duration
	RepeatUndo       int // Total script undo calls, including the first. Zero defaults to two.
	Torture          bool
	Seed             int64
	// FaultProxyUpstream, when set, starts a local fault proxy in script mode
	// and exports its URL to the act and undo commands.
	FaultProxyUpstream string
	ExtraEnv           []string
	// RecordCassette writes the target's answers to this file; ReplayCassette
	// answers from such a file without reaching the target. Manifest (HTTP
	// driver) and script mode only.
	RecordCassette string
	ReplayCassette string

	// FilterPhases restricts execution to only the listed canonical fault phases.
	FilterPhases []PhaseName
	// SkipPhases excludes the listed canonical fault phases from execution.
	SkipPhases []PhaseName

	tape *cassette
}

// nextID numbers run IDs and call keys. With a cassette the sequence is the
// recorded one.
func (o Options) nextID() int64 {
	if o.tape != nil {
		return o.tape.nextID()
	}
	return time.Now().UnixNano()
}

// Run executes the deterministic fault matrix and returns a Report.
func Run(ctx context.Context, opts Options) (report *Report, err error) {
	events, start := &eventLog{}, time.Now()
	opts.events = events
	defer func() {
		if report != nil {
			report.startedAt, report.endedAt, report.events = start, time.Now(), events.events
		}
	}()
	pf, err := NewPhaseFilter(opts.FilterPhases, opts.SkipPhases)
	if err != nil {
		return nil, err
	}
	if opts.Input == nil {
		opts.Input = map[string]any{}
	}
	if opts.Mode == "" {
		switch {
		case opts.ChainPath != "":
			opts.Mode = ModeChain
		case opts.ProbeCmd != "" || opts.ActCmd != "" || opts.UndoCmd != "":
			opts.Mode = ModeScript
		case opts.MCPURL != "" || opts.MCPCmd != "":
			opts.Mode = ModeMCP
		default:
			opts.Mode = ModeManifest
		}
	}
	if opts.RecordCassette != "" || opts.ReplayCassette != "" {
		return runWithCassette(ctx, opts, pf)
	}
	return runMode(ctx, opts, pf)
}

func runWithCassette(ctx context.Context, opts Options, pf *PhaseFilter) (*Report, error) {
	if opts.Mode != ModeManifest && opts.Mode != ModeScript {
		return nil, fmt.Errorf("verify: record/replay supports manifest and script mode, not %s mode", opts.Mode)
	}
	c, err := newCassette(opts.RecordCassette, opts.ReplayCassette)
	if err != nil {
		return nil, err
	}
	opts.tape = c
	if c.replay {
		if opts.Mode == ModeScript && opts.FaultProxyUpstream == "" {
			opts.FaultProxyUpstream = replayUpstream
		}
		if opts.Mode == ModeManifest && opts.TargetURL == "" {
			opts.TargetURL = replayUpstream
		}
	} else if opts.Mode == ModeScript && opts.FaultProxyUpstream == "" {
		return nil, errors.New("verify: --record in script mode requires --fault-proxy-upstream")
	} else if opts.Mode == ModeManifest && opts.TargetURL == "" {
		return nil, errors.New("verify: --record in manifest mode requires --target-url")
	}
	report, err := runMode(ctx, opts, pf)
	if err != nil {
		// A replay mismatch is usually why the run failed, so it goes first.
		if c.replay && c.err != nil {
			return nil, c.err
		}
		return nil, err
	}
	if err := c.finish(); err != nil {
		return nil, err
	}
	return report, nil
}

func runMode(ctx context.Context, opts Options, pf *PhaseFilter) (*Report, error) {
	switch opts.Mode {
	case ModeScript:
		return runScriptMode(ctx, opts, pf)
	case ModeMCP:
		return runMCPMode(ctx, opts, pf)
	case ModeManifest:
		return runManifestMode(ctx, opts, pf)
	case ModeChain:
		if pf.Active() {
			return nil, errors.New("verify: --filter-phase and --skip-phase are not supported in chain mode")
		}
		return runChainMode(ctx, opts)
	default:
		return nil, fmt.Errorf("verify: unsupported mode %q", opts.Mode)
	}
}

func runManifestMode(ctx context.Context, opts Options, pf *PhaseFilter) (*Report, error) {
	if opts.ManifestPath == "" {
		return nil, errors.New("verify: --manifest is required in manifest mode")
	}
	manifestCandidates := []PhaseName{
		PhaseHappyPathRoundtrip,
		PhaseClientRetryDedup,
		PhaseMidForwardTimeout,
		PhaseConcurrentDriftCAS,
		PhaseMidCompensateRecovery,
		PhaseGuardOrGateBoundary,
	}
	if opts.Torture {
		manifestCandidates = append(manifestCandidates, PhaseMidflightPermissionRevoke)
	}
	if !pf.hasAny(manifestCandidates) {
		return nil, fmt.Errorf("verify: phase filter selected no runnable phases for %s mode", ModeManifest)
	}
	m, errs := ocs.ValidateFile(opts.ManifestPath)
	if len(errs) > 0 {
		return nil, fmt.Errorf("verify: manifest validation failed: %s", errs[0].Error())
	}

	report := &Report{ToolName: m.Metadata.Name, Mode: ModeManifest}

	// Build isolated runtime using a temp SQLite WAL ledger.
	dir, err := os.MkdirTemp("", "sagad-verify-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(dir, "verify.db"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = store.Close() }()
	if err := store.MigrateUp(ctx); err != nil {
		return nil, err
	}

	// Optionally wrap HTTP target URL in our in-process fault-injection proxy.
	var proxy *faultProxy
	testManifest := cloneManifestWithTarget(m, opts.TargetURL)
	if testManifest.Spec.Driver == ocs.DriverHTTP && opts.TargetURL != "" {
		proxy, err = newFaultProxy(opts.TargetURL)
		if err != nil {
			return nil, fmt.Errorf("verify: start fault proxy: %w", err)
		}
		defer proxy.close()
		proxy.events = opts.events
		testManifest = cloneManifestWithTarget(m, proxy.url())
		if opts.tape != nil {
			opts.tape.attach(proxy)
		}
	}
	if proxy == nil && opts.tape != nil {
		return nil, errors.New("verify: record/replay needs a manifest with the http driver")
	}

	secretMap := map[string]string{}
	if opts.StripeTestKeyEnv != "" && m.Spec.CredentialRef != "" {
		if v := os.Getenv(opts.StripeTestKeyEnv); v != "" {
			secretMap[m.Spec.CredentialRef] = v
		}
	}
	if opts.PostgresDSN != "" && m.Spec.CredentialRef != "" {
		secretMap[m.Spec.CredentialRef] = opts.PostgresDSN
	}
	r := runner.NewRunner(fallbackSecretProvider{overrides: secretMap})
	drift := &extractDriftDriver{Driver: runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true})}
	r.OnRetry = opts.events.driverRetry
	r.RegisterDriver(ocs.DriverHTTP, drift)
	mcpDriver := runner.NewMCPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true})
	defer func() { _ = mcpDriver.Close() }()
	r.RegisterDriver(ocs.DriverMCP, mcpDriver)

	var pgPool *pgxpool.Pool
	if testManifest.Spec.Driver == ocs.DriverPostgres {
		if opts.PostgresDSN == "" {
			return nil, errors.New("verify: --postgres-dsn is required for postgres manifests")
		}
		pgPool, err = pgxpool.New(ctx, opts.PostgresDSN)
		if err != nil {
			return nil, fmt.Errorf("verify: connect postgres: %w", err)
		}
		defer pgPool.Close()
		r.RegisterDriver(ocs.DriverPostgres, runner.NewPostgresDriver(pgPool))
	}

	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("v", 32)))
	if err != nil {
		return nil, err
	}
	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{testManifest.Metadata.Name: testManifest}
	polAction := policy.ActionAllow
	if testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
		polAction = policy.ActionGateApproval
	}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "verify-tool", Tool: testManifest.Metadata.Name, Action: polAction}},
	}, manifests)
	if err != nil {
		return nil, err
	}
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)

	createResource := testManifest.Spec.Preflight != nil && ocs.PreflightNeedsForwardOutput(testManifest.Spec.Preflight)

	probeState := func(runID string, seq int, fwd map[string]any, beforeForward bool) (string, error) {
		return probeTarget(ctx, r, testManifest, opts.Input, runID, seq, fwd, beforeForward)
	}

	// Phase 1: HAPPY_PATH_ROUNDTRIP (3-point target state probe: S0 -> S1 != S0 -> S2 == S0 or compensated)
	compRule := strings.TrimSpace(opts.CompensationRule)
	if compRule == "" {
		compRule = strings.TrimSpace(testManifest.Spec.CompensationAssert)
	}
	appendPhaseIfSelected(report, pf, PhaseHappyPathRoundtrip, func() (PhaseStatus, string, string, string) {
		if testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
			return StatusSkip, "irreversible tool requires human gate (covered by GUARD_OR_GATE_BOUNDARY)", "", ""
		}
		if testManifest.Spec.Preflight == nil {
			return StatusUnverified, "no preflight state probe configured; cannot verify target state restoration", "", ""
		}
		runID := fmt.Sprintf("verify_happy_%d", opts.nextID())
		s0, err := probeState(runID, 0, nil, true)
		if err != nil {
			return StatusFail, fmt.Sprintf("baseline probe S0 failed: %v", err), "", ""
		}
		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: testManifest.Metadata.Name,
			Input:    opts.Input,
		})
		if err != nil {
			return StatusFail, fmt.Sprintf("forward failed: %v", err), s0, ""
		}
		if res.State != saga.StateCommitted {
			return StatusFail, fmt.Sprintf("expected COMMITTED, got %s", res.State), s0, ""
		}
		fwdOut := res.Extracted
		s1, err := probeState(runID, 1, fwdOut, false)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-forward probe S1 failed: %v", err), s0, ""
		}
		if s1 == s0 {
			return StatusFail, fmt.Sprintf("forward did not mutate target state: S0=%s S1=%s", s0, s1), s0, s1
		}
		rb, err := exec.RollbackRun(ctx, runID, "verifier", "happy path roundtrip")
		if err != nil {
			return StatusFail, fmt.Sprintf("rollback failed: %v", err), s0, s1
		}
		if rb.Status != string(saga.RunCompensated) {
			return StatusFail, fmt.Sprintf("expected COMPENSATED, got %s (dlq=%d)", rb.Status, rb.DlqCount), s0, s1
		}
		s2, err := probeState(runID, 2, fwdOut, false)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-rollback probe S2 failed: %v", err), s0, ""
		}
		if rb.Leftovers != nil && !rb.Leftovers.IsEmpty() {
			report.Leftovers = rb.Leftovers
		}
		if s2 != s0 {
			_, s0Val := ParseNormalizedState(s0, opts.IgnoreFields)
			_, s2Val := ParseNormalizedState(s2, opts.IgnoreFields)
			if compRule != "" {
				if ok, compMsg, cErr := evalCompensationRule(compRule, s0Val, s2Val); cErr == nil && ok {
					return StatusPass, fmt.Sprintf("verified COMPENSATED via offsetting entry (%s): S0=%s -> S1=%s -> S2=%s", compMsg, s0, s1, s2), s0, s2
				}
			}
			diffs, _ := ComputeStateDiffs(s0Val, s2Val, s0, s2)
			if report.Leftovers == nil {
				report.Leftovers = &leftovers.Report{Target: testManifest.Metadata.Name, ReasonCode: "RESIDUAL_STATE_AFTER_UNDO"}
			}
			report.Leftovers.ResidualDiffs = append(report.Leftovers.ResidualDiffs, diffs...)
			report.Leftovers.SideEffects = append(report.Leftovers.SideEffects, leftovers.BuildDeclaredSideEffects(testManifest.Spec.Leftovers, opts.Input)...)
			return StatusFail, fmt.Sprintf("target state NOT restored after undo (silent leak): S0=%s S1=%s S2=%s", s0, s1, s2), s0, s2
		}
		return StatusPass, fmt.Sprintf("verified S0=%s -> S1=%s -> S2=%s (COMPENSATED)", s0, s1, s2), s0, s2
	})
	if n := len(report.Phases); n > 0 && report.Phases[n-1].Phase == PhaseHappyPathRoundtrip {
		p := &report.Phases[n-1]
		switch {
		case p.Status == StatusPass && strings.Contains(p.Detail, "verified COMPENSATED via offsetting entry"):
			p.EffectClass = EffectCompensated
		case p.Status == StatusPass:
			p.EffectClass = EffectRestored
		case p.Status == StatusFail:
			p.EffectClass = EffectLeftOver
		case testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible:
			p.EffectClass = EffectIrreversible
		}
	}

	// Phase 2: CLIENT_RETRY_DEDUP (send duplicate call with identical key + verify target applied once)
	appendPhaseIfSelected(report, pf, PhaseClientRetryDedup, func() (PhaseStatus, string, string, string) {
		if testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
			return StatusSkip, "irreversible tool gated", "", ""
		}
		if testManifest.Spec.Preflight == nil {
			return StatusUnverified, "no preflight state probe configured; cannot verify idempotent retry", "", ""
		}
		runID := fmt.Sprintf("verify_dedup_%d", opts.nextID())
		callKey := fmt.Sprintf("dedup_key_%s", runID)
		s0, err := probeState(runID, 0, nil, true)
		if err != nil {
			return StatusFail, fmt.Sprintf("baseline probe S0 failed: %v", err), "", ""
		}
		var beforeFwd int64
		if proxy != nil {
			beforeFwd = proxy.forwardsObserved.Load()
		}
		r1, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:         runID,
			AgentID:       "verifier",
			ToolName:      testManifest.Metadata.Name,
			ClientCallKey: callKey,
			Input:         opts.Input,
		})
		if err != nil {
			return StatusFail, fmt.Sprintf("first forward failed: %v", err), s0, ""
		}
		fwdOut := r1.Extracted
		s1, err := probeState(runID, 1, fwdOut, false)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-forward probe S1 failed: %v", err), s0, ""
		}
		// Replay exact same call with identical ClientCallKey through gateway.
		opts.events.add("retry", "kind", "client_replay")
		r2, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:         runID,
			AgentID:       "verifier",
			ToolName:      testManifest.Metadata.Name,
			ClientCallKey: callKey,
			Input:         opts.Input,
		})
		if err != nil {
			return StatusFail, fmt.Sprintf("retry forward failed: %v", err), s0, s1
		}
		if r2.StepSeq != r1.StepSeq {
			return StatusFail, fmt.Sprintf("gateway allocated duplicate step_seq=%d (expected %d)", r2.StepSeq, r1.StepSeq), s0, s1
		}
		// Also probe target-level Idempotency-Key handling directly when forward references forward_idempotency_key.
		var step *ledger.Step
		_ = store.WithTx(ctx, func(tx ledger.Tx) error {
			step, _ = tx.GetStep(ctx, runID, r1.StepSeq)
			return nil
		})
		if step != nil && testManifest.Spec.Driver == ocs.DriverHTTP && operationUsesForwardIdempotencyKey(testManifest.Spec.Forward) {
			fwdRetryRes, _ := r.RunForward(ctx, testManifest, runner.TemplateContext{
				Input: opts.Input,
				Tx: runner.TxMeta{
					RunID:                    step.RunID,
					StepID:                   step.ID,
					StepSeq:                  step.StepSeq,
					ForwardIdempotencyKey:    step.ForwardIdempotencyKey,
					CompensateIdempotencyKey: step.CompensateIdempotencyKey,
				},
			})
			if createResource && fwdRetryRes != nil {
				origRaw, _ := json.Marshal(fwdOut)
				retryRaw, _ := json.Marshal(fwdRetryRes.Extracted)
				if string(origRaw) != string(retryRaw) {
					return StatusFail, fmt.Sprintf("duplicate create mutation detected on retry: orig=%s retry=%s", string(origRaw), string(retryRaw)), string(origRaw), string(retryRaw)
				}
			}
		}
		s1Retry, err := probeState(runID, 2, fwdOut, false)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-retry probe failed: %v", err), s1, ""
		}
		if s1Retry != s1 {
			return StatusFail, fmt.Sprintf("duplicate mutation detected on retry: S1=%s S1_retry=%s", s1, s1Retry), s1, s1Retry
		}
		if _, err := exec.RollbackRun(ctx, runID, "verifier", "dedup cleanup"); err != nil {
			return StatusFail, fmt.Sprintf("dedup rollback failed: %v", err), s0, s1Retry
		}
		s2, err := probeState(runID, 3, fwdOut, false)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-rollback probe S2 failed: %v", err), s0, ""
		}
		if s2 != s0 {
			return StatusFail, fmt.Sprintf("dedup rollback leaked state: S0=%s S2=%s", s0, s2), s0, s2
		}
		if proxy != nil && step == nil {
			if delta := proxy.forwardsObserved.Load() - beforeFwd; delta > 1 {
				return StatusFail, fmt.Sprintf("expected at most 1 forward mutation, observed %d", delta), s0, s1Retry
			}
		}
		return StatusPass, fmt.Sprintf("retry deduped (step_seq=%d, S1==S1_retry=%s, restored S2=%s)", r1.StepSeq, s1, s2), s0, s2
	})

	// Phase 3: MID_FORWARD_TIMEOUT_UNKNOWN
	appendPhaseIfSelected(report, pf, PhaseMidForwardTimeout, func() (PhaseStatus, string, string, string) {
		if proxy == nil || testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
			return StatusSkip, "requires HTTP target URL fault proxy and reversible tool", "", ""
		}
		runID := fmt.Sprintf("verify_timeout_%d", opts.nextID())
		s0, _ := probeState(runID, 0, nil, true)
		proxy.dropNextForward.Store(true)
		_, fwdErr := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: testManifest.Metadata.Name,
			Input:    opts.Input,
		})
		proxy.dropNextForward.Store(false)
		if fwdErr == nil {
			_, _ = exec.RollbackRun(ctx, runID, "verifier", "timeout cleanup")
			return StatusFail, "expected error from fault-injected mid-forward drop", s0, ""
		}
		var steps []*ledger.Step
		_ = store.WithTx(ctx, func(tx ledger.Tx) error {
			steps, _ = tx.ListSteps(ctx, runID)
			return nil
		})
		if len(steps) != 1 {
			return StatusFail, fmt.Sprintf("expected 1 step, got %d", len(steps)), s0, ""
		}
		if saga.StepState(steps[0].State) != saga.StateUnknown {
			return StatusFail, fmt.Sprintf("expected UNKNOWN after dropped response, got %s", steps[0].State), s0, ""
		}
		rb, rbErr := exec.RollbackRun(ctx, runID, "verifier", "timeout rollback")
		if rbErr != nil {
			return StatusFail, fmt.Sprintf("rollback after UNKNOWN failed: %v", rbErr), s0, ""
		}
		var fwdOut map[string]any
		_ = store.WithTx(ctx, func(tx ledger.Tx) error {
			steps, _ = tx.ListSteps(ctx, runID)
			return nil
		})
		if len(steps) > 0 && len(steps[0].OutputJSON) > 0 {
			_ = json.Unmarshal(steps[0].OutputJSON, &fwdOut)
		}
		if createResource && !ocs.HasRequiredForwardKeys(testManifest.Spec.Preflight, fwdOut) {
			if rb.Status == string(saga.RunPartiallyCompensated) && rb.DlqCount >= 1 {
				return StatusPass, fmt.Sprintf("dropped response entered UNKNOWN and failed safe without create identifier (%s, dlq=%d)", rb.Status, rb.DlqCount), s0, ""
			}
			return StatusFail, fmt.Sprintf("timeout-after-write did not route create resource cleanly (status=%s, dlq=%d)", rb.Status, rb.DlqCount), s0, ""
		}
		s2, s2Err := probeState(runID, 2, fwdOut, false)
		if rb.Status == string(saga.RunCompensated) {
			if s2Err == nil && s0 != "" && s2 != s0 {
				return StatusFail, fmt.Sprintf("claimed COMPENSATED after timeout but leaked state: S0=%s S2=%s", s0, s2), s0, s2
			}
			return StatusPass, fmt.Sprintf("dropped response entered UNKNOWN and reconciled cleanly (S2=%s)", s2), s0, s2
		}
		if rb.Status == string(saga.RunPartiallyCompensated) && rb.DlqCount >= 1 {
			return StatusPass, fmt.Sprintf("dropped response entered UNKNOWN and failed safe (%s, dlq=%d, S2=%s)", rb.Status, rb.DlqCount, s2), s0, s2
		}
		return StatusFail, fmt.Sprintf("timeout-after-write left unsafe state: S0=%s S2=%s (status=%s, dlq=%d)", s0, s2, rb.Status, rb.DlqCount), s0, s2
	})

	// Phase 4: CONCURRENT_DRIFT_CAS
	appendPhaseIfSelected(report, pf, PhaseConcurrentDriftCAS, func() (PhaseStatus, string, string, string) {
		if testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
			return StatusSkip, "irreversible tool gated", "", ""
		}
		if opts.DriftHook == "" {
			return StatusSkip, "no --drift-hook supplied for external state mutation", "", ""
		}
		runID := fmt.Sprintf("verify_drift_%d", opts.nextID())
		if _, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: testManifest.Metadata.Name,
			Input:    opts.Input,
		}); err != nil {
			return StatusFail, fmt.Sprintf("forward failed: %v", err), "", ""
		}
		opts.events.add("fault_injection", "fault", "concurrent_drift")
		if err := runDriftHook(ctx, opts.DriftHook); err != nil {
			return StatusFail, fmt.Sprintf("drift hook failed: %v", err), "", ""
		}
		rb, err := exec.RollbackRun(ctx, runID, "verifier", "drift check rollback")
		if err != nil {
			return StatusFail, fmt.Sprintf("rollback error: %v", err), "", ""
		}
		if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount < 1 {
			return StatusFail, fmt.Sprintf("expected PARTIALLY_COMPENSATED with dlq>=1, got %s (dlq=%d)", rb.Status, rb.DlqCount), "", ""
		}
		return StatusPass, fmt.Sprintf("drift detected and routed to DLQ (dlq_count=%d)", rb.DlqCount), "", ""
	})

	// Phase 5: MID_COMPENSATE_CRASH_RECOVERY
	appendPhaseIfSelected(report, pf, PhaseMidCompensateRecovery, func() (PhaseStatus, string, string, string) {
		if proxy == nil || testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
			return StatusSkip, "requires HTTP target URL fault proxy and reversible tool", "", ""
		}
		if testManifest.Spec.Preflight == nil {
			return StatusUnverified, "no preflight state probe configured; cannot verify compensation crash recovery", "", ""
		}
		runID := fmt.Sprintf("verify_comp_crash_%d", opts.nextID())
		s0, err := probeState(runID, 0, nil, true)
		if err != nil {
			return StatusFail, fmt.Sprintf("baseline probe S0 failed: %v", err), "", ""
		}
		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: testManifest.Metadata.Name,
			Input:    opts.Input,
		})
		if err != nil {
			return StatusFail, fmt.Sprintf("forward failed: %v", err), s0, ""
		}
		fwdOut := res.Extracted
		s1, err := probeState(runID, 1, fwdOut, false)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-forward probe S1 failed: %v", err), s0, ""
		}
		if s1 == s0 {
			return StatusFail, fmt.Sprintf("forward did not mutate target state: S0=%s S1=%s", s0, s1), s0, s1
		}

		// Simulate a mid-compensation daemon crash: acquire a short lease, enter
		// COMPENSATING, let the lease expire, arm dropNextComp, then run reaper recovery.
		var fwdStep *ledger.Step
		_ = store.WithTx(ctx, func(tx ledger.Tx) error {
			fwdStep, _ = tx.GetStep(ctx, runID, res.StepSeq)
			return nil
		})
		if fwdStep == nil {
			return StatusFail, "missing step row before crash simulation", s0, s1
		}
		if err := coord.AcquireLease(ctx, runID, res.StepSeq, "crashed-worker", 1*time.Millisecond); err != nil {
			return StatusFail, fmt.Sprintf("acquire crash lease failed: %v", err), s0, s1
		}
		if err := coord.TransitionStep(ctx, runID, res.StepSeq, saga.StateCompensating, fwdStep.OutputJSON); err != nil {
			return StatusFail, fmt.Sprintf("transition to COMPENSATING failed: %v", err), s0, s1
		}
		time.Sleep(40 * time.Millisecond)

		proxy.dropNextComp.Store(true)
		if err := exec.ReapExpiredLeases(ctx); err != nil {
			proxy.dropNextComp.Store(false)
			return StatusFail, fmt.Sprintf("lease reap crash recovery failed: %v", err), s0, s1
		}
		proxy.dropNextComp.Store(false)

		rb, err := exec.RollbackRun(ctx, runID, "verifier", "finalize comp crash recovery")
		if err != nil {
			return StatusFail, fmt.Sprintf("post-recovery rollback failed: %v", err), s0, s1
		}
		s2, err := probeState(runID, 2, fwdOut, false)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-recovery probe S2 failed: %v", err), s0, s1
		}
		if rb.Status != string(saga.RunCompensated) || rb.DlqCount > 0 {
			if rb.Leftovers != nil && !rb.Leftovers.IsEmpty() {
				report.Leftovers = rb.Leftovers
			}
			return StatusFail, fmt.Sprintf("compensation crash recovery did not complete cleanly (status=%s, dlq=%d, S0=%s, S2=%s)", rb.Status, rb.DlqCount, s0, s2), s0, s2
		}
		if s2 != s0 {
			_, s0Val := ParseNormalizedState(s0, opts.IgnoreFields)
			_, s2Val := ParseNormalizedState(s2, opts.IgnoreFields)
			diffs, _ := ComputeStateDiffs(s0Val, s2Val, s0, s2)
			if report.Leftovers == nil {
				report.Leftovers = &leftovers.Report{Target: testManifest.Metadata.Name, ReasonCode: "RESIDUAL_STATE_AFTER_UNDO"}
			}
			report.Leftovers.ResidualDiffs = append(report.Leftovers.ResidualDiffs, diffs...)
			return StatusFail, fmt.Sprintf("target state NOT restored after compensation crash recovery: S0=%s S1=%s S2=%s", s0, s1, s2), s0, s2
		}
		return StatusPass, fmt.Sprintf("compensation crash recovered safely S0=%s -> S1=%s -> S2=%s (status=%s, dlq=%d)", s0, s1, s2, rb.Status, rb.DlqCount), s0, s2
	})

	// Phase 6: GUARD_OR_GATE_BOUNDARY
	appendPhaseIfSelected(report, pf, PhaseGuardOrGateBoundary, func() (PhaseStatus, string, string, string) {
		switch {
		case testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible:
			runID := fmt.Sprintf("verify_gate_%d", opts.nextID())
			var s0 string
			if testManifest.Spec.Preflight != nil {
				var pErr error
				s0, pErr = probeState(runID, 0, nil, true)
				if pErr != nil {
					return StatusFail, fmt.Sprintf("baseline probe S0 before gate failed: %v", pErr), "", ""
				}
			}
			_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:    runID,
				AgentID:  "verifier",
				ToolName: testManifest.Metadata.Name,
				Input:    opts.Input,
			})
			var ge *gateway.GateError
			if !errors.As(err, &ge) {
				return StatusFail, fmt.Sprintf("expected AWAITING_GATE, got %v", err), s0, ""
			}
			var sAfter string
			if testManifest.Spec.Preflight != nil && !createResource {
				var aErr error
				sAfter, aErr = probeState(runID, 1, nil, true)
				if aErr != nil {
					return StatusFail, fmt.Sprintf("post-gate probe failed: %v", aErr), s0, ""
				}
				if sAfter != s0 {
					return StatusFail, fmt.Sprintf("gated call mutated target state while AWAITING_GATE: S0=%s S_after=%s", s0, sAfter), s0, sAfter
				}
			}
			rb, rbErr := exec.RollbackRun(ctx, runID, "verifier", "gate boundary")
			if rbErr != nil {
				return StatusFail, fmt.Sprintf("rollback failed: %v", rbErr), s0, sAfter
			}
			return StatusPass, fmt.Sprintf("irreversible tool paused at AWAITING_GATE with zero target mutation (rollback=%s)", rb.Status), s0, sAfter

		case testManifest.Spec.ReversibilityGuard != nil:
			if strings.TrimSpace(opts.GuardSetupHook) == "" {
				return StatusSkip, "no --guard-setup-hook configured to place live target into guard-blocking state", "", ""
			}
			if testManifest.Spec.Preflight == nil {
				return StatusUnverified, "no preflight state probe configured; cannot verify live guard boundary", "", ""
			}
			runID := fmt.Sprintf("verify_guard_%d", opts.nextID())
			s0, err := probeState(runID, 0, nil, true)
			if err != nil {
				return StatusFail, fmt.Sprintf("baseline probe S0 failed: %v", err), "", ""
			}
			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:    runID,
				AgentID:  "verifier",
				ToolName: testManifest.Metadata.Name,
				Input:    opts.Input,
			})
			if err != nil {
				return StatusFail, fmt.Sprintf("forward before guard hook failed: %v", err), s0, ""
			}
			fwdOut := res.Extracted
			if hErr := runDriftHook(ctx, opts.GuardSetupHook); hErr != nil {
				return StatusFail, fmt.Sprintf("guard setup hook failed: %v", hErr), s0, ""
			}
			sGuard, err := probeState(runID, 1, fwdOut, false)
			if err != nil {
				return StatusFail, fmt.Sprintf("guard-state probe failed: %v", err), s0, ""
			}
			rb, rbErr := exec.RollbackRun(ctx, runID, "verifier", "live guard boundary")
			if rbErr != nil {
				return StatusFail, fmt.Sprintf("rollback failed during guard check: %v", rbErr), sGuard, ""
			}
			sAfter, err := probeState(runID, 2, fwdOut, false)
			if err != nil {
				return StatusFail, fmt.Sprintf("post-guard probe failed: %v", err), sGuard, ""
			}
			if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount < 1 {
				return StatusFail, fmt.Sprintf("reversibilityGuard did not block rollback (got status=%s, dlq=%d, S_after=%s)", rb.Status, rb.DlqCount, sAfter), sGuard, sAfter
			}
			if sAfter != sGuard {
				return StatusFail, fmt.Sprintf("target state changed despite reversibilityGuard violation: S_guard=%s S_after=%s", sGuard, sAfter), sGuard, sAfter
			}
			return StatusPass, fmt.Sprintf("live reversibilityGuard blocked unsafe undo (status=%s, dlq=%d, unchanged=%s)", rb.Status, rb.DlqCount, sAfter), sGuard, sAfter

		default:
			return StatusSkip, "no guard or gate configured on manifest", "", ""
		}
	})

	if opts.Torture && proxy != nil && testManifest.Spec.Reversibility != ocs.ReversibilityIrreversible {
		appendPhaseIfSelected(report, pf, PhaseMidflightPermissionRevoke, func() (PhaseStatus, string, string, string) {
			runID := fmt.Sprintf("verify_revoke_%d", opts.nextID())
			if _, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:    runID,
				AgentID:  "verifier",
				ToolName: testManifest.Metadata.Name,
				Input:    opts.Input,
			}); err != nil {
				return StatusFail, fmt.Sprintf("forward failed: %v", err), "", ""
			}
			proxy.revokeNextCompAuth.Store(true)
			rb, err := exec.RollbackRun(ctx, runID, "verifier", "simulate 403 undo")
			proxy.revokeNextCompAuth.Store(false)
			if err != nil {
				return StatusFail, fmt.Sprintf("rollback failed: %v", err), "", ""
			}
			if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount < 1 {
				return StatusFail, fmt.Sprintf("expected PARTIALLY_COMPENSATED + dlq>=1 on 403 undo, got %s (dlq=%d)", rb.Status, rb.DlqCount), "", ""
			}
			if rb.Leftovers == nil || rb.Leftovers.ReasonCode != "UNDO_PERMISSION_DENIED" {
				return StatusFail, "expected UNDO_PERMISSION_DENIED leftovers report on 403 undo", "", ""
			}
			report.Leftovers = rb.Leftovers
			return StatusPass, fmt.Sprintf("revoked undo auth failed closed to DLQ (reason=%s, dlq=%d)", rb.Leftovers.ReasonCode, rb.DlqCount), "", ""
		})
	}

	if pf.Active() && len(report.Phases) == 0 {
		return nil, fmt.Errorf("verify: phase filter selected no runnable phases for %s mode", ModeManifest)
	}
	drift.report(report)
	report.finalize()
	return report, nil
}

// probeTarget reads the state of a manifest's target through its preflight probe.
func probeTarget(ctx context.Context, r *runner.Runner, m *ocs.Manifest, input map[string]any, runID string, seq int, fwd map[string]any, beforeForward bool) (string, error) {
	if m.Spec.Preflight == nil {
		return "", errors.New("no preflight probe configured")
	}
	createResource := ocs.PreflightNeedsForwardOutput(m.Spec.Preflight)
	if createResource && beforeForward {
		return `{"exists":false}`, nil
	}
	if createResource && !ocs.HasRequiredForwardKeys(m.Spec.Preflight, fwd) {
		return "", errors.New("create-resource probe missing required .forward.* output keys")
	}
	res, pErr := r.RunPreflight(ctx, m, runner.TemplateContext{
		Input:   input,
		Forward: fwd,
		Tx: runner.TxMeta{
			RunID:   runID,
			StepID:  fmt.Sprintf("%s:%d", runID, seq),
			StepSeq: seq,
		},
	})
	if pErr != nil {
		if createResource && strings.Contains(pErr.Error(), "http 404 ") {
			return `{"exists":false}`, nil
		}
		return "", pErr
	}
	if createResource {
		if !probeCreateResourceExists(m.Spec.Preflight, res.Extracted) {
			return `{"exists":false}`, nil
		}
		stateMap := map[string]any{"exists": true}
		for k, v := range res.Extracted {
			if v != nil {
				stateMap[k] = v
			}
		}
		raw, _ := json.Marshal(stateMap)
		return string(raw), nil
	}
	raw, _ := json.Marshal(res.Extracted)
	return string(raw), nil
}

func runMCPMode(ctx context.Context, opts Options, pf *PhaseFilter) (*Report, error) {
	if (opts.MCPURL == "") == (opts.MCPCmd == "") || opts.ActionTool == "" || opts.UndoTool == "" {
		return nil, errors.New("verify: exactly one of --mcp-url or --mcp-cmd, plus --action-tool and --undo-tool, are required in mcp mode")
	}
	mcpCandidates := []PhaseName{
		PhaseHappyPathRoundtrip,
		PhaseClientRetryDedup,
		PhaseMidForwardTimeout,
		PhaseConcurrentDriftCAS,
		PhaseMidCompensateRecovery,
		PhaseGuardOrGateBoundary,
	}
	if !pf.hasAny(mcpCandidates) {
		return nil, fmt.Errorf("verify: phase filter selected no runnable phases for %s mode", ModeMCP)
	}
	report := &Report{ToolName: opts.ActionTool, Mode: ModeMCP}
	if opts.MCPCmd != "" {
		return runMCPStdioMode(ctx, opts, pf, report)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	sessionID, protocolVer, _ := runner.DoMCPStreamableHandshake(ctx, client, opts.MCPURL, nil, "sagactl-verify")
	if sessionID != "" {
		defer func() {
			dCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if dReq, dErr := http.NewRequestWithContext(dCtx, http.MethodDelete, opts.MCPURL, nil); dErr == nil {
				dReq.Header.Set("Mcp-Session-Id", sessionID)
				if protocolVer != "" {
					dReq.Header.Set("MCP-Protocol-Version", protocolVer)
				}
				if dResp, doErr := client.Do(dReq); doErr == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(dResp.Body, 4*1024))
					_ = dResp.Body.Close()
				}
			}
		}()
	}
	var nextID int64

	callTool := func(name string, args map[string]any) (map[string]any, error) {
		nextID++
		reqID := nextID
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      reqID,
			"method":  "tools/call",
			"params":  map[string]any{"name": name, "arguments": args},
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, opts.MCPURL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
			if protocolVer != "" {
				req.Header.Set("MCP-Protocol-Version", protocolVer)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		const maxMCPReadBytes = 4 << 20
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMCPReadBytes+1))
		if err != nil {
			return nil, err
		}
		if len(raw) > maxMCPReadBytes {
			return nil, fmt.Errorf("mcp response exceeded %d byte limit", maxMCPReadBytes)
		}
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("mcp HTTP %d: %s", resp.StatusCode, string(raw))
		}
		env, parseErr := runner.ParseMCPHTTPResponse(resp.Header.Get("Content-Type"), raw, reqID)
		if parseErr != nil {
			return nil, parseErr
		}
		if env.Error != nil {
			return nil, fmt.Errorf("mcp error %d: %s", env.Error.Code, env.Error.Message)
		}
		if env.Result != nil {
			if isErr, _ := env.Result["isError"].(bool); isErr {
				return nil, fmt.Errorf("mcp tool %q returned isError=true: %v", name, env.Result["content"])
			}
			return env.Result, nil
		}
		return map[string]any{}, nil
	}

	appendMCPToolPairPhases(report, opts, pf, callTool)
	report.finalize()
	return report, nil
}

// appendMCPToolPairPhases runs the standalone MCP tool-pair phases over
// either transport (Streamable HTTP or stdio) via callTool.
func appendMCPToolPairPhases(report *Report, opts Options, pf *PhaseFilter, callTool func(name string, args map[string]any) (map[string]any, error)) {
	appendPhaseIfSelected(report, pf, PhaseHappyPathRoundtrip, func() (PhaseStatus, string, string, string) {
		if opts.ProbeTool == "" {
			return StatusUnverified, "no --probe-tool configured; cannot verify target state restoration", "", ""
		}
		b, err := callTool(opts.ProbeTool, opts.Input)
		if err != nil {
			return StatusFail, fmt.Sprintf("baseline probe S0 failed: %v", err), "", ""
		}
		beforeRaw, _ := json.Marshal(b)
		beforeJSON := string(beforeRaw)

		if _, err := callTool(opts.ActionTool, opts.Input); err != nil {
			return StatusFail, fmt.Sprintf("action tool failed: %v", err), beforeJSON, ""
		}
		s1Map, err := callTool(opts.ProbeTool, opts.Input)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-action probe S1 failed: %v", err), beforeJSON, ""
		}
		s1Raw, _ := json.Marshal(s1Map)
		s1JSON := string(s1Raw)
		if s1JSON == beforeJSON {
			return StatusFail, fmt.Sprintf("action did not mutate target state: S0=%s S1=%s", beforeJSON, s1JSON), beforeJSON, s1JSON
		}

		if _, err := callTool(opts.UndoTool, opts.Input); err != nil {
			return StatusFail, fmt.Sprintf("undo tool failed: %v", err), beforeJSON, s1JSON
		}
		a, err := callTool(opts.ProbeTool, opts.Input)
		if err != nil {
			return StatusFail, fmt.Sprintf("post-undo probe S2 failed: %v", err), beforeJSON, ""
		}
		afterRaw, _ := json.Marshal(a)
		afterJSON := string(afterRaw)
		if beforeJSON != afterJSON {
			return StatusFail, fmt.Sprintf("state mismatch after undo: S0=%s S1=%s S2=%s", beforeJSON, s1JSON, afterJSON), beforeJSON, afterJSON
		}
		return StatusPass, fmt.Sprintf("MCP verified S0=%s -> S1=%s -> S2=%s", beforeJSON, s1JSON, afterJSON), beforeJSON, afterJSON
	})

	for _, skipped := range []PhaseName{
		PhaseClientRetryDedup,
		PhaseMidForwardTimeout,
		PhaseConcurrentDriftCAS,
		PhaseMidCompensateRecovery,
		PhaseGuardOrGateBoundary,
	} {
		if !pf.ShouldRun(skipped) {
			continue
		}
		report.Phases = append(report.Phases, PhaseResult{
			Phase:  skipped,
			Status: StatusSkip,
			Detail: "standalone MCP tool-pair mode (wrap with OCS manifest for full fault injection)",
		})
	}
}

// runMCPStdioMode spawns a local stdio MCP server (--mcp-cmd) and runs
// the same tool-pair phases as Streamable HTTP mode. The process tree
// is killed on timeout/cancellation and when verification finishes;
// host secrets are not passed unless explicitly allowed.
func runMCPStdioMode(ctx context.Context, opts Options, pf *PhaseFilter, report *Report) (*Report, error) {
	argv, err := runner.SplitCommandLine(opts.MCPCmd)
	if err != nil {
		return nil, fmt.Errorf("verify: --mcp-cmd: %w", err)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	startCtx, cancel := context.WithTimeout(ctx, timeout)
	client, err := runner.StartMCPStdio(startCtx, runner.MCPStdioConfig{
		Command: argv[0], Args: argv[1:], Env: opts.MCPEnv,
		InheritEnv: opts.MCPInheritEnv, ClientName: "sagactl-verify",
	})
	cancel()
	if err != nil {
		return nil, fmt.Errorf("verify: start stdio MCP server: %w", err)
	}
	defer func() { _ = client.Close() }()

	callTool := func(name string, args map[string]any) (map[string]any, error) {
		callCtx, callCancel := context.WithTimeout(ctx, timeout)
		defer callCancel()
		result, err := client.CallTool(callCtx, name, args)
		if err != nil {
			return nil, err
		}
		if isErr, _ := result["isError"].(bool); isErr {
			return nil, fmt.Errorf("mcp tool %q returned isError=true: %v", name, result["content"])
		}
		return result, nil
	}
	appendMCPToolPairPhases(report, opts, pf, callTool)
	report.finalize()
	return report, nil
}

func runTimedPhase(name PhaseName, fn func() (PhaseStatus, string, string, string)) PhaseResult {
	start := time.Now()
	status, detail, before, after := fn()
	return PhaseResult{
		startedAt:  start,
		endedAt:    time.Now(),
		Phase:      name,
		Status:     status,
		DurationMs: time.Since(start).Milliseconds(),
		Detail:     detail,
		Before:     before,
		After:      after,
	}
}

func runDriftHook(ctx context.Context, rawCmd string) error {
	if strings.TrimSpace(rawCmd) == "" {
		return nil
	}
	_, _, err := runSubprocess(ctx, 15*time.Second, rawCmd, os.Environ())
	return err
}

func cloneManifestWithTarget(m *ocs.Manifest, targetURL string) *ocs.Manifest {
	if m == nil || targetURL == "" {
		return m
	}
	cp := *m
	cp.Spec.Preflight = rewriteOpURL(m.Spec.Preflight, targetURL)
	cp.Spec.Forward = rewriteOpURL(m.Spec.Forward, targetURL)
	cp.Spec.Compensate = rewriteOpURL(m.Spec.Compensate, targetURL)
	return &cp
}

func rewriteOpURL(op *ocs.Operation, targetBase string) *ocs.Operation {
	if op == nil || op.URL == "" {
		return op
	}
	parsedBase, err := url.Parse(targetBase)
	if err != nil {
		return op
	}
	parsedOp, err := url.Parse(op.URL)
	if err != nil {
		return op
	}
	cp := *op
	cp.URL = parsedBase.Scheme + "://" + parsedBase.Host + parsedOp.Path
	if parsedOp.RawQuery != "" {
		cp.URL += "?" + parsedOp.RawQuery
	}
	return &cp
}

type fallbackSecretProvider struct {
	overrides map[string]string
}

func (f fallbackSecretProvider) Resolve(ctx context.Context, ref string) (string, error) {
	if v, ok := f.overrides[ref]; ok && v != "" {
		return v, nil
	}
	return (runner.EnvSecretProvider{}).Resolve(ctx, ref)
}

func operationUsesForwardIdempotencyKey(op *ocs.Operation) bool {
	if op == nil {
		return false
	}
	if strings.Contains(op.URL, "forward_idempotency_key") || strings.Contains(op.BodyTemplate, "forward_idempotency_key") {
		return true
	}
	for _, v := range op.Headers {
		if strings.Contains(v, "forward_idempotency_key") {
			return true
		}
	}
	return false
}

func probeCreateResourceExists(op *ocs.Operation, extracted map[string]any) bool {
	if op != nil && len(op.Extract) > 0 && len(extracted) == 0 {
		return false
	}
	if ex, ok := extracted["exists"].(bool); ok {
		return ex
	}
	if arch, ok := extracted["archived"].(bool); ok && arch {
		return false
	}
	if archAt, ok := extracted["archived_at"]; ok && archAt != nil {
		if s := strings.TrimSpace(fmt.Sprint(archAt)); s != "" && s != "<nil>" {
			return false
		}
	}
	if st, ok := extracted["state"].(string); ok {
		switch strings.ToLower(strings.TrimSpace(st)) {
		case "archived", "canceled", "cancelled", "deleted":
			return false
		}
	}
	return true
}
