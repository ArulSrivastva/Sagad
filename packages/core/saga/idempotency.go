package saga

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
)

// Phase identifies the execution phase for deterministic idempotency key derivation.
type Phase string

const (
	PhaseForward    Phase = "forward"
	PhaseCompensate Phase = "compensate"
)

// DeriveIdempotencyKey deterministically derives a 42-character idempotency key
// from immutable step identifiers so crash recovery always regenerates identical keys.
func DeriveIdempotencyKey(runID string, stepSeq int, phase Phase) (string, error) {
	if runID == "" {
		return "", errors.New("saga: runID must not be empty")
	}
	if stepSeq < 1 {
		return "", fmt.Errorf("saga: stepSeq must be >= 1, got %d", stepSeq)
	}

	var prefix string
	switch phase {
	case PhaseForward:
		prefix = "sagad_fwd_"
	case PhaseCompensate:
		prefix = "sagad_cmp_"
	default:
		return "", fmt.Errorf("saga: invalid phase %q", phase)
	}

	input := runID + ":" + strconv.Itoa(stepSeq) + ":" + string(phase)
	sum := sha256.Sum256([]byte(input))
	return prefix + hex.EncodeToString(sum[:])[:32], nil
}
