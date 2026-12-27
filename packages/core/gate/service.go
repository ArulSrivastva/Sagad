// Package gate implements durable commit gates and HMAC-SHA256 approval callbacks.
package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

var gateBlockedCIDRs = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("0.0.0.0/32"),
	netip.MustParsePrefix("::/128"),
}

func gateSSRFControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("gate: invalid webhook address %q", address)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("gate: unparseable webhook IP %q", host)
	}
	addr = addr.Unmap()
	for _, p := range gateBlockedCIDRs {
		if p.Contains(addr) {
			return fmt.Errorf("gate: webhook destination %s blocked by SSRF guard", addr)
		}
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("gate: webhook destination %s is non-routable", addr)
	}
	return nil
}

// ErrConflict is returned when approving or rejecting a step not in AWAITING_GATE.
var ErrConflict = errors.New("gate: step is not awaiting approval")

// ErrGateExpired is returned when approving a step whose gate_expires_at has passed.
var ErrGateExpired = errors.New("gate: approval window expired")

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

// NewService constructs a durable gate Service with SSRF-guarded webhook delivery.
func NewService(cfg Config, store ledger.LedgerStore, coord *saga.Coordinator) *Service {
	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	if !cfg.AllowPrivateNetwork {
		dialer.Control = gateSSRFControl
	}
	return &Service{
		cfg:   cfg,
		store: store,
		coord: coord,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: &http.Transport{DialContext: dialer.DialContext},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("gate: webhook redirects are rejected")
			},
		},
		nowFn: func() time.Time { return time.Now().UTC() },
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
		if step.GateExpiresAt != nil && s.nowFn().After(*step.GateExpiresAt) {
			expPayload, _ := json.Marshal(map[string]any{
				"operator_id": operatorID,
				"reason":      "gate_timeout_expired",
				"decision":    "reject",
			})
			if err := s.coord.TransitionStepTx(ctx, tx, runID, stepSeq, saga.StateRejected, expPayload); err != nil {
				return err
			}
			return ErrGateExpired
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
		return s.coord.TransitionStepTx(ctx, tx, runID, stepSeq, saga.StateRejected, payload)
	}); err != nil {
		return err
	}
	if run.OnFailure == "auto_rollback" && s.OnAutoRollback != nil {
		return s.OnAutoRollback(ctx, runID, operatorID, reason)
	}
	return nil
}
