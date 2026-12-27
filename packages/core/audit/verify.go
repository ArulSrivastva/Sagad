package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
)

// ErrEmptyAuditTrail is returned when VerifyRun or ExportReceipt finds zero events.
var ErrEmptyAuditTrail = errors.New("audit: empty audit trail")

// ReceiptVersion is the canonical version string for portable signed receipts.
const ReceiptVersion = "receipt.sagad.io/v1alpha1"

// VerifyResult reports the outcome of offline hash-chain verification for a run.
type VerifyResult struct {
	RunID          string `json:"run_id"`
	Valid          bool   `json:"valid"`
	EventCount     int    `json:"event_count"`
	HeadHash       string `json:"head_hash,omitempty"`
	FirstBrokenSeq int    `json:"first_broken_seq,omitempty"`
	FailureReason  string `json:"failure_reason,omitempty"`
}

// StepSummary summarizes a step inside an exported SignedReceipt.
type StepSummary struct {
	StepSeq       int    `json:"step_seq"`
	ToolName      string `json:"tool_name"`
	Reversibility string `json:"reversibility"`
	State         string `json:"state"`
}

// SignedReceipt is a portable, HMAC-signed accountability artifact for a run.
type SignedReceipt struct {
	ReceiptVersion   string        `json:"receiptVersion"`
	RunID            string        `json:"run_id"`
	Mode             string        `json:"mode"`
	RunStatus        string        `json:"run_status"`
	EventCount       int           `json:"event_count"`
	ChainHeadHash    string        `json:"chain_head_hash"`
	Steps            []StepSummary `json:"steps"`
	ExportedAt       time.Time     `json:"exported_at"`
	ReceiptSignature string        `json:"receipt_signature"`
}

// VerifyRun replays the complete HMAC-SHA256 hash chain for runID from GenesisPrevHash.
func VerifyRun(ctx context.Context, store ledger.LedgerStore, signingKey []byte, runID string) (*VerifyResult, error) {
	if len(signingKey) < MinSigningKeyBytes {
		return nil, ErrInvalidSigningKey
	}
	var events []*ledger.AuditEvent
	if err := store.WithTx(ctx, func(tx ledger.Tx) error {
		var err error
		events, err = tx.ListAuditEvents(ctx, runID)
		return err
	}); err != nil {
		return nil, err
	}
	return verifyEvents(signingKey, runID, events)
}

func verifyEvents(signingKey []byte, runID string, events []*ledger.AuditEvent) (*VerifyResult, error) {
	if len(events) == 0 {
		return &VerifyResult{
			RunID:         runID,
			Valid:         false,
			EventCount:    0,
			FailureReason: ErrEmptyAuditTrail.Error(),
		}, ErrEmptyAuditTrail
	}

	expectedPrev := GenesisPrevHash
	for idx, ev := range events {
		expectedSeq := idx + 1
		if ev.Seq != expectedSeq {
			return &VerifyResult{
				RunID:          runID,
				Valid:          false,
				EventCount:     len(events),
				FirstBrokenSeq: expectedSeq,
				FailureReason:  fmt.Sprintf("non-contiguous seq: expected %d, got %d", expectedSeq, ev.Seq),
			}, nil
		}
		if ev.PrevHash != expectedPrev {
			return &VerifyResult{
				RunID:          runID,
				Valid:          false,
				EventCount:     len(events),
				FirstBrokenSeq: ev.Seq,
				FailureReason:  fmt.Sprintf("prev_hash mismatch at seq %d", ev.Seq),
			}, nil
		}
		computed, err := CanonicalHash(signingKey, expectedPrev, ev)
		if err != nil {
			return &VerifyResult{
				RunID:          runID,
				Valid:          false,
				EventCount:     len(events),
				FirstBrokenSeq: ev.Seq,
				FailureReason:  err.Error(),
			}, nil
		}
		if !hmac.Equal([]byte(computed), []byte(ev.EventHash)) {
			return &VerifyResult{
				RunID:          runID,
				Valid:          false,
				EventCount:     len(events),
				FirstBrokenSeq: ev.Seq,
				FailureReason:  fmt.Sprintf("event_hash mismatch at seq %d", ev.Seq),
			}, nil
		}
		expectedPrev = ev.EventHash
	}

	return &VerifyResult{
		RunID:      runID,
		Valid:      true,
		EventCount: len(events),
		HeadHash:   expectedPrev,
	}, nil
}

// ExportReceipt verifies the run's hash chain and exports a signed portable receipt
// from a single atomic database transaction snapshot (zero TOCTOU mismatch).
func ExportReceipt(ctx context.Context, store ledger.LedgerStore, signingKey []byte, runID string) (*SignedReceipt, error) {
	if len(signingKey) < MinSigningKeyBytes {
		return nil, ErrInvalidSigningKey
	}
	var events []*ledger.AuditEvent
	var run *ledger.Run
	var steps []*ledger.Step
	if err := store.WithTx(ctx, func(tx ledger.Tx) error {
		var txErr error
		events, txErr = tx.ListAuditEvents(ctx, runID)
		if txErr != nil {
			return txErr
		}
		run, txErr = tx.GetRun(ctx, runID)
		if txErr != nil {
			return txErr
		}
		steps, txErr = tx.ListSteps(ctx, runID)
		return txErr
	}); err != nil {
		return nil, err
	}
	vr, err := verifyEvents(signingKey, runID, events)
	if err != nil {
		return nil, err
	}
	if !vr.Valid {
		return nil, fmt.Errorf("audit: cannot export receipt for invalid chain (seq %d: %s)", vr.FirstBrokenSeq, vr.FailureReason)
	}

	summaries := make([]StepSummary, len(steps))
	for i, s := range steps {
		summaries[i] = StepSummary{
			StepSeq:       s.StepSeq,
			ToolName:      s.ToolName,
			Reversibility: s.Reversibility,
			State:         s.State,
		}
	}

	receipt := &SignedReceipt{
		ReceiptVersion: ReceiptVersion,
		RunID:          run.RunID,
		Mode:           run.Mode,
		RunStatus:      run.Status,
		EventCount:     vr.EventCount,
		ChainHeadHash:  vr.HeadHash,
		Steps:          summaries,
		ExportedAt:     time.Now().UTC().Truncate(time.Microsecond),
	}
	sig, err := signReceipt(signingKey, receipt)
	if err != nil {
		return nil, err
	}
	receipt.ReceiptSignature = sig
	return receipt, nil
}

// VerifyReceipt validates the HMAC-SHA256 signature on an exported SignedReceipt.
func VerifyReceipt(signingKey []byte, receipt *SignedReceipt) error {
	if len(signingKey) < MinSigningKeyBytes {
		return ErrInvalidSigningKey
	}
	if receipt == nil {
		return errors.New("audit: receipt must not be nil")
	}
	expected, err := signReceipt(signingKey, receipt)
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(expected), []byte(receipt.ReceiptSignature)) {
		return errors.New("audit: receipt signature mismatch")
	}
	return nil
}

func signReceipt(signingKey []byte, r *SignedReceipt) (string, error) {
	body := struct {
		ReceiptVersion string        `json:"receiptVersion"`
		RunID          string        `json:"run_id"`
		Mode           string        `json:"mode"`
		RunStatus      string        `json:"run_status"`
		EventCount     int           `json:"event_count"`
		ChainHeadHash  string        `json:"chain_head_hash"`
		Steps          []StepSummary `json:"steps"`
		ExportedAt     time.Time     `json:"exported_at"`
	}{
		ReceiptVersion: r.ReceiptVersion,
		RunID:          r.RunID,
		Mode:           r.Mode,
		RunStatus:      r.RunStatus,
		EventCount:     r.EventCount,
		ChainHeadHash:  r.ChainHeadHash,
		Steps:          r.Steps,
		ExportedAt:     r.ExportedAt.UTC().Truncate(time.Microsecond),
	}
	canonical, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, signingKey)
	mac.Write(canonical)
	return hex.EncodeToString(mac.Sum(nil)), nil
}
