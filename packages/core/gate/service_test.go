package gate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

func TestGateCallbackHMACAndDurabilityAcrossRestart(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "gate.db")
	secret := []byte("gate-webhook-secret-32-bytes-long")

	// Instance A: pause step in AWAITING_GATE, then close DB to simulate restart.
	storeA, err := ledger.NewSQLiteStore(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := storeA.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	coordA := saga.NewCoordinator(storeA, nil)
	if err := coordA.StartRun(ctx, "r_gate", "v1alpha1", "auto_rollback"); err != nil {
		t.Fatal(err)
	}
	if _, err := coordA.RegisterStep(ctx, "r_gate", 1, "stripe.refund.create", "irreversible", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := coordA.TransitionStep(ctx, "r_gate", 1, saga.StateAwaitingGate, nil); err != nil {
		t.Fatal(err)
	}
	_ = storeA.Close()

	// Instance B: reopen fresh store on same SQLite DB.
	storeB, err := ledger.NewSQLiteStore(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = storeB.Close() }()
	coordB := saga.NewCoordinator(storeB, nil)
	svc := gate.NewService(gate.Config{WebhookSecret: secret}, storeB, coordB)

	body, _ := json.Marshal(gate.CallbackDecision{
		RunID:      "r_gate",
		StepSeq:    1,
		Decision:   "approve",
		OperatorID: "op_alice",
		Reason:     "verified ticket",
	})
	now := time.Now().UTC().Unix()

	// 1. Bad signature -> 401
	reqBad := httptest.NewRequest(http.MethodPost, "/callback", bytes.NewReader(body))
	reqBad.Header.Set(gate.HeaderTimestamp, strconv.FormatInt(now, 10))
	reqBad.Header.Set(gate.HeaderSignature, "v1=deadbeef")
	recBad := httptest.NewRecorder()
	svc.HandleCallbackHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("bad sig status = %d, want 401", recBad.Code)
	}

	// 2. Stale timestamp (>300s) -> 401
	staleTS := now - 600
	reqStale := httptest.NewRequest(http.MethodPost, "/callback", bytes.NewReader(body))
	reqStale.Header.Set(gate.HeaderTimestamp, strconv.FormatInt(staleTS, 10))
	reqStale.Header.Set(gate.HeaderSignature, gate.SignPayload(secret, staleTS, body))
	recStale := httptest.NewRecorder()
	svc.HandleCallbackHTTP(recStale, reqStale)
	if recStale.Code != http.StatusUnauthorized {
		t.Fatalf("stale ts status = %d, want 401", recStale.Code)
	}

	// 3. Valid callback resumes step across restart -> 200
	reqOK := httptest.NewRequest(http.MethodPost, "/callback", bytes.NewReader(body))
	reqOK.Header.Set(gate.HeaderTimestamp, strconv.FormatInt(now, 10))
	reqOK.Header.Set(gate.HeaderSignature, gate.SignPayload(secret, now, body))
	recOK := httptest.NewRecorder()
	svc.HandleCallbackHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid callback status = %d, body=%s", recOK.Code, recOK.Body.String())
	}

	// 4. Duplicate approve fails with ErrConflict
	if err := svc.ApproveStep(ctx, "r_gate", 1, "op_bob", "duplicate"); !errors.Is(err, gate.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate approve, got %v", err)
	}
}
