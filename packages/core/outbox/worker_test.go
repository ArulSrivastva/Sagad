package outbox_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/outbox"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

func newOutboxTestStore(t *testing.T) ledger.LedgerStore {
	t.Helper()
	s, err := ledger.NewSQLiteStore(context.Background(), filepath.Join(t.TempDir(), "outbox.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := s.MigrateUp(context.Background()); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOutboxWorkerDispatchesDueEntry(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message_id":"msg_1"}`))
	}))
	defer srv.Close()

	ctx := context.Background()
	store := newOutboxTestStore(t)
	coord := saga.NewCoordinator(store, nil)

	r := runner.NewRunner(runner.MapSecretProvider{})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))

	manifests := map[string]*ocs.Manifest{
		"webhook.email.send": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "webhook.email.send", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityDelayedRecall,
				Driver:        ocs.DriverHTTP,
				RecallWindow:  "1s",
				InputSchema:   map[string]any{"type": "object"},
				Forward: &ocs.Operation{
					TimeoutMs: 2000,
					Method:    "POST",
					URL:       srv.URL,
					Extract:   map[string]string{"message_id": "$.message_id"},
				},
			},
		},
	}

	if err := coord.StartRun(ctx, "r_ob_1", "v1alpha1", "auto_rollback"); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.RegisterStep(ctx, "r_ob_1", 1, "webhook.email.send", "delayed_recall", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := coord.TransitionStep(ctx, "r_ob_1", 1, saga.StateOutboxHeld, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.WithTx(ctx, func(tx ledger.Tx) error {
		return tx.EnqueueOutbox(ctx, &ledger.OutboxEntry{
			ID:            "ob_1",
			RunID:         "r_ob_1",
			StepSeq:       1,
			Status:        "HELD",
			DispatchAfter: now.Add(-1 * time.Second),
			CreatedAt:     now,
			UpdatedAt:     now,
		})
	}); err != nil {
		t.Fatal(err)
	}

	worker := outbox.NewWorker(outbox.Config{WorkerID: "w1", Tick: 20 * time.Millisecond}, store, coord, r, manifests)
	if err := worker.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}

	if hits.Load() != 1 {
		t.Fatalf("expected 1 outbound HTTP call, got %d", hits.Load())
	}
	if err := store.WithTx(ctx, func(tx ledger.Tx) error {
		step, err := tx.GetStep(ctx, "r_ob_1", 1)
		if err != nil {
			return err
		}
		if saga.StepState(step.State) != saga.StateCommitted {
			t.Fatalf("step state = %s, want COMMITTED", step.State)
		}
		ob, err := tx.GetOutboxByStep(ctx, "r_ob_1", 1)
		if err != nil {
			return err
		}
		if ob.Status != "DISPATCHED" {
			t.Fatalf("outbox status = %s, want DISPATCHED", ob.Status)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestOutboxCancelledRunDispatchesZeroRequests(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx := context.Background()
	store := newOutboxTestStore(t)
	coord := saga.NewCoordinator(store, nil)
	r := runner.NewRunner(runner.MapSecretProvider{})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))

	manifests := map[string]*ocs.Manifest{
		"webhook.email.send": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "webhook.email.send", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityDelayedRecall,
				Driver:        ocs.DriverHTTP,
				RecallWindow:  "1s",
				InputSchema:   map[string]any{"type": "object"},
				Forward:       &ocs.Operation{TimeoutMs: 2000, Method: "POST", URL: srv.URL},
			},
		},
	}

	if err := coord.StartRun(ctx, "r_cancel", "v1alpha1", "auto_rollback"); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.RegisterStep(ctx, "r_cancel", 1, "webhook.email.send", "delayed_recall", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := coord.TransitionStep(ctx, "r_cancel", 1, saga.StateOutboxHeld, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.WithTx(ctx, func(tx ledger.Tx) error {
		return tx.EnqueueOutbox(ctx, &ledger.OutboxEntry{
			ID:            "ob_cancel",
			RunID:         "r_cancel",
			StepSeq:       1,
			Status:        "HELD",
			DispatchAfter: now.Add(-1 * time.Second),
			CreatedAt:     now,
			UpdatedAt:     now,
		})
	}); err != nil {
		t.Fatal(err)
	}

	// Cancel run before polling.
	if err := store.WithTx(ctx, func(tx ledger.Tx) error {
		_, err := tx.CancelRunOutbox(ctx, "r_cancel", now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := coord.TransitionStep(ctx, "r_cancel", 1, saga.StateCancelledInOutbox, nil); err != nil {
		t.Fatal(err)
	}

	worker := outbox.NewWorker(outbox.Config{WorkerID: "w1", Tick: 15 * time.Millisecond}, store, coord, r, manifests)
	runCtx, cancel := context.WithTimeout(ctx, 60*time.Millisecond)
	defer cancel()
	worker.Run(runCtx)

	if hits.Load() != 0 {
		t.Fatalf("expected 0 outbound HTTP calls for cancelled run, got %d", hits.Load())
	}
}
