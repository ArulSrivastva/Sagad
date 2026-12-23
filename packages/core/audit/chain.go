// Package audit implements single-transaction HMAC-SHA256 hash-chained audit
// logging, secret redaction, offline tamper verification, and signed receipts.
package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

// MinSigningKeyBytes is the minimum required HMAC-SHA256 signing key length.
const MinSigningKeyBytes = 32

// GenesisPrevHash is the prev_hash used for seq=1 in every run's audit chain.
var GenesisPrevHash = strings.Repeat("0", 64)

// ErrInvalidSigningKey is returned when the signing key is missing or shorter than 32 bytes.
var ErrInvalidSigningKey = errors.New("audit: signing key must be at least 32 bytes")

// CanonicalizeJSON re-marshals valid JSON so object keys are lexicographically
// sorted and whitespace is stripped, guaranteeing cross-backend parity.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return []byte("{}"), nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("audit: canonicalize json: %w", err)
	}
	return json.Marshal(v)
}

// CanonicalHash computes HMAC-SHA256 over the canonical event tuple using UTC
// microsecond precision so SQLite WAL and PostgreSQL 16 produce bit-identical hashes.
func CanonicalHash(signingKey []byte, prevHash string, ev *ledger.AuditEvent) (string, error) {
	if len(signingKey) < MinSigningKeyBytes {
		return "", ErrInvalidSigningKey
	}
	if ev == nil {
		return "", errors.New("audit: event must not be nil")
	}
	canonPayload, err := CanonicalizeJSON(ev.PayloadJSON)
	if err != nil {
		return "", err
	}
	ts := ev.CreatedAt.UTC().Truncate(time.Microsecond)
	tuple := prevHash + "|" +
		ev.RunID + "|" +
		strconv.Itoa(ev.Seq) + "|" +
		strconv.Itoa(ev.StepSeq) + "|" +
		ev.StateFrom + "|" +
		ev.StateTo + "|" +
		strconv.FormatInt(ts.UnixMicro(), 10) + "|" +
		string(canonPayload)

	mac := hmac.New(sha256.New, signingKey)
	mac.Write([]byte(tuple))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// ChainRecorder implements saga.AuditRecorder by appending hash-chained rows
// strictly inside the caller's active ledger.Tx (zero dual-writes).
type ChainRecorder struct {
	signingKey []byte
}

// NewChainRecorder constructs a ChainRecorder, failing closed if signingKey < 32 bytes.
func NewChainRecorder(signingKey []byte) (*ChainRecorder, error) {
	if len(signingKey) < MinSigningKeyBytes {
		return nil, ErrInvalidSigningKey
	}
	cp := make([]byte, len(signingKey))
	copy(cp, signingKey)
	return &ChainRecorder{signingKey: cp}, nil
}

// RecordTransition locks the latest audit_events row in tx, redacts secrets,
// truncates timestamp to UTC microseconds at write time, computes HMAC-SHA256,
// and appends the new row inside the exact same SQL transaction.
func (r *ChainRecorder) RecordTransition(ctx context.Context, tx ledger.Tx, ev saga.TransitionEvent) error {
	seq := 1
	prevHash := GenesisPrevHash
	latest, err := tx.GetLatestAuditEvent(ctx, ev.RunID)
	if err == nil {
		seq = latest.Seq + 1
		prevHash = latest.EventHash
	} else if !errors.Is(err, ledger.ErrNotFound) {
		return fmt.Errorf("audit: get latest event: %w", err)
	}

	raw := ev.Payload
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	redacted, err := RedactPayload(raw, ev.RedactFields)
	if err != nil {
		// Fall back to scrubbed JSON wrapper if caller passed non-JSON payload.
		escaped, _ := json.Marshal(string(ScrubSecrets(raw)))
		redacted = []byte(`{"raw":` + string(escaped) + `}`)
	}
	scrubbed := ScrubSecrets(redacted)
	canonPayload, err := CanonicalizeJSON(scrubbed)
	if err != nil {
		return err
	}

	// Truncate at WRITE TIME so SQLite WAL and PostgreSQL TIMESTAMPTZ store bit-identical timestamps.
	ts := ev.At.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	ts = ts.Truncate(time.Microsecond)

	auditEv := &ledger.AuditEvent{
		ID:          fmt.Sprintf("%s:audit:%d", ev.RunID, seq),
		RunID:       ev.RunID,
		Seq:         seq,
		StepSeq:     ev.StepSeq,
		StateFrom:   string(ev.StateFrom),
		StateTo:     string(ev.StateTo),
		PayloadJSON: canonPayload,
		PrevHash:    prevHash,
		CreatedAt:   ts,
	}
	hash, err := CanonicalHash(r.signingKey, prevHash, auditEv)
	if err != nil {
		return err
	}
	auditEv.EventHash = hash

	if err := tx.AppendAuditEvent(ctx, auditEv); err != nil {
		return fmt.Errorf("audit: append event seq %d: %w", seq, err)
	}
	return nil
}
