package sim

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
)

func TestPlanSyntheticAndLivePreflightMarkers(t *testing.T) {
	ctx := context.Background()
	forwardCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"balance": -1200})
			return
		}
		forwardCalled = true
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "plan.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}

	m := &ocs.Manifest{
		APIVersion: ocs.APIVersion,
		Kind:       ocs.Kind,
		Metadata:   ocs.Metadata{Name: "acct.credit", Version: "0.1.0"},
		Spec: ocs.Spec{
			Driver:        ocs.DriverHTTP,
			Reversibility: ocs.ReversibilityReversible,
			InputSchema:   map[string]any{"type": "object"},
			Preflight: &ocs.Operation{
				TimeoutMs: 5000,
				Method:    http.MethodGet,
				URL:       srv.URL + "/acct",
				Extract:   map[string]string{"balance": "$.balance"},
			},
			Forward: &ocs.Operation{
				TimeoutMs: 5000,
				Method:    http.MethodPost,
				URL:       srv.URL + "/credit",
			},
			Shadow: &ocs.ShadowConfig{
				ResourceKey:  "acct:{{ .input.id }}",
				Field:        "balance",
				InitialValue: 0,
				ForwardValue: -500,
			},
		},
	}
	manifests := map[string]*ocs.Manifest{"acct.credit": m}
	trace := []TraceCall{{Tool: "acct.credit", Input: map[string]any{"id": "1"}}}

	// Offline mode must mark [SYNTHETIC] and state_source=synthetic.
	offEng, err := NewShadowEngine(store, manifests, NewStateOverlay())
	if err != nil {
		t.Fatalf("NewShadowEngine offline: %v", err)
	}
	offRep, err := offEng.RunPlan(ctx, "plan_off", trace)
	if err != nil {
		t.Fatalf("RunPlan offline: %v", err)
	}
	if offRep.StateSource != "synthetic" || !strings.Contains(offRep.FormatDiff(), "[SYNTHETIC]") {
		t.Fatalf("expected synthetic markers, got source=%q diff:\n%s", offRep.StateSource, offRep.FormatDiff())
	}

	// Live preflight mode queries GET only and never calls forward.
	liveEng, err := NewShadowEngine(store, manifests, NewStateOverlay())
	if err != nil {
		t.Fatalf("NewShadowEngine live: %v", err)
	}
	compRunner := runner.NewRunner(runner.EnvSecretProvider{})
	compRunner.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	if err := liveEng.SeedFromLivePreflight(ctx, compRunner, trace); err != nil {
		t.Fatalf("SeedFromLivePreflight: %v", err)
	}
	if forwardCalled {
		t.Fatal("SeedFromLivePreflight must never call forward")
	}
	liveRep, err := liveEng.RunPlan(ctx, "plan_live", trace)
	if err != nil {
		t.Fatalf("RunPlan live: %v", err)
	}
	if liveRep.StateSource != "live_preflight" || strings.Contains(liveRep.FormatDiff(), "[SYNTHETIC]") {
		t.Fatalf("expected live_preflight without [SYNTHETIC], got source=%q diff:\n%s", liveRep.StateSource, liveRep.FormatDiff())
	}
}
