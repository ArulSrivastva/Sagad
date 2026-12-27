package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

func TestCumulativeEntitySpendCap(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"balance": 0})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "cbtxn_1", "ending_balance": -4500})
	}))
	defer srv.Close()

	dbPath := filepath.Join(t.TempDir(), "cap.db")
	store, err := ledger.NewSQLiteStore(ctx, dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}

	rec, err := audit.NewChainRecorder([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewChainRecorder: %v", err)
	}
	coord := saga.NewCoordinator(store, rec)

	m := &ocs.Manifest{
		APIVersion: ocs.APIVersion,
		Kind:       ocs.Kind,
		Metadata:   ocs.Metadata{Name: "credit.issue", Version: "0.1.0"},
		Spec: ocs.Spec{
			Driver:        ocs.DriverHTTP,
			Reversibility: ocs.ReversibilityReversible,
			InputSchema:   map[string]any{"type": "object"},
			Preflight: &ocs.Operation{
				TimeoutMs: 5000,
				Method:    http.MethodGet,
				URL:       srv.URL + "/customer",
				Extract:   map[string]string{"balance": "$.balance"},
			},
			Forward: &ocs.Operation{
				TimeoutMs: 5000,
				Method:    http.MethodPost,
				URL:       srv.URL + "/credit",
				Extract:   map[string]string{"id": "$.id"},
			},
			Compensate: &ocs.Operation{
				TimeoutMs: 5000,
				Method:    http.MethodPost,
				URL:       srv.URL + "/reverse",
			},
		},
	}
	manifests := map[string]*ocs.Manifest{"credit.issue": m}
	polCfg := &policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "1.0.0",
		DefaultAction: "deny",
		Rules: []policy.Rule{
			{
				ID:     "credit-entity-cap",
				Tool:   "credit.issue",
				Action: policy.ActionAllow,
				CumulativeLimit: &policy.CumulativeLimit{
					Field:        "amount_cents",
					MaxTotal:     10000,
					Scope:        "entity",
					GroupByField: "customer_id",
					Window:       "1h",
					Action:       policy.ActionGateApproval,
				},
			},
		},
	}
	pe, err := policy.NewEngine(polCfg, manifests)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	compRunner := runner.NewRunner(runner.EnvSecretProvider{})
	compRunner.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	exec := NewExecutor(store, coord, pe, compRunner, nil, manifests)

	// Steps 1 & 2 ($45 each = $90 <= $100) must succeed.
	for i, key := range []string{"k1", "k2"} {
		res, err := exec.ExecuteToolCall(ctx, CallRequest{
			RunID:         "run_cap_1",
			AgentID:       "bot",
			ToolName:      "credit.issue",
			ClientCallKey: key,
			Input:         map[string]any{"customer_id": "cus_1", "amount_cents": 4500},
		})
		if err != nil || res.State != saga.StateCommitted {
			t.Fatalf("step %d expected COMMITTED, got res=%+v err=%v", i+1, res, err)
		}
	}

	// Step 3 ($45 -> $135 > $100) must pause at AWAITING_GATE.
	_, err = exec.ExecuteToolCall(ctx, CallRequest{
		RunID:         "run_cap_2",
		AgentID:       "bot",
		ToolName:      "credit.issue",
		ClientCallKey: "k3",
		Input:         map[string]any{"customer_id": "cus_1", "amount_cents": 4500},
	})
	if !errors.Is(err, ErrAwaitingGate) {
		t.Fatalf("step 3 expected ErrAwaitingGate from cumulativeLimit, got %v", err)
	}
}
