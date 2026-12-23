package saga_test

import (
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

func TestDeriveIdempotencyKey(t *testing.T) {
	fwd1, err := saga.DeriveIdempotencyKey("run_01", 1, saga.PhaseForward)
	if err != nil {
		t.Fatalf("DeriveIdempotencyKey forward: %v", err)
	}
	fwd1Again, err := saga.DeriveIdempotencyKey("run_01", 1, saga.PhaseForward)
	if err != nil {
		t.Fatalf("DeriveIdempotencyKey forward repeat: %v", err)
	}
	if fwd1 != fwd1Again {
		t.Fatalf("non-deterministic key: %q != %q", fwd1, fwd1Again)
	}
	if !strings.HasPrefix(fwd1, "sagad_fwd_") || len(fwd1) != 42 {
		t.Fatalf("unexpected forward key format/len: %q (len %d)", fwd1, len(fwd1))
	}

	cmp1, err := saga.DeriveIdempotencyKey("run_01", 1, saga.PhaseCompensate)
	if err != nil {
		t.Fatalf("DeriveIdempotencyKey compensate: %v", err)
	}
	if !strings.HasPrefix(cmp1, "sagad_cmp_") || len(cmp1) != 42 {
		t.Fatalf("unexpected compensate key format/len: %q (len %d)", cmp1, len(cmp1))
	}
	if fwd1 == cmp1 {
		t.Fatal("forward and compensate keys must differ")
	}

	fwd2, _ := saga.DeriveIdempotencyKey("run_01", 2, saga.PhaseForward)
	fwdOtherRun, _ := saga.DeriveIdempotencyKey("run_02", 1, saga.PhaseForward)
	if fwd1 == fwd2 || fwd1 == fwdOtherRun {
		t.Fatal("keys must differ across step_seq and run_id")
	}

	invalidCases := []struct {
		name    string
		runID   string
		stepSeq int
		phase   saga.Phase
	}{
		{"empty runID", "", 1, saga.PhaseForward},
		{"zero stepSeq", "run_01", 0, saga.PhaseForward},
		{"negative stepSeq", "run_01", -3, saga.PhaseCompensate},
		{"invalid phase", "run_01", 1, saga.Phase("rollback")},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := saga.DeriveIdempotencyKey(tc.runID, tc.stepSeq, tc.phase); err == nil {
				t.Fatalf("expected error for %+v", tc)
			}
		})
	}
}
