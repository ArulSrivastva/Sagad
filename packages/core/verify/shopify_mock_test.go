package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

const (
	shopifyTestToken  = "mock-shopify-admin-token" //nolint:gosec // G101: mock test fixture value.
	shopifyTestOrigin = "https://test-shop.myshopify.com"
	shopifyOrderPath  = "/admin/api/2026-10/orders/42.json"
	shopifyCancelPath = "/admin/api/2026-10/orders/42/cancel.json"
	shopifyCancelBody = `{"reason":"customer","email":false}`
)

type shopifyMockState struct {
	mu          sync.Mutex
	cancelledAt any
	updatedAt   string
	methods     []string
}

func (s *shopifyMockState) snapshot() (any, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancelledAt, append([]string(nil), s.methods...)
}

func newStrictShopifyMock(t *testing.T) (*httptest.Server, *shopifyMockState) {
	t.Helper()
	state := &shopifyMockState{updatedAt: "2026-12-30T10:00:00Z"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Shopify-Access-Token") != shopifyTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		state.mu.Lock()
		defer state.mu.Unlock()
		switch r.URL.Path {
		case shopifyOrderPath:
			body, err := io.ReadAll(r.Body)
			if err != nil || len(body) != 0 || r.Method != http.MethodGet {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		case shopifyCancelPath:
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var payload struct {
				Reason string `json:"reason"`
				Email  *bool  `json:"email"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&payload); err != nil || payload.Reason != "customer" || payload.Email == nil || *payload.Email {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) || state.cancelledAt != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			state.cancelledAt = "2026-12-30T10:01:00Z"
			state.updatedAt = "2026-12-30T10:01:00Z"
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		state.methods = append(state.methods, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"order": map[string]any{
			"id": 42, "cancelled_at": state.cancelledAt, "updated_at": state.updatedAt,
			"financial_status": "pending", "fulfillment_status": nil,
		}})
	}))
	t.Cleanup(server.Close)
	return server, state
}

func TestStrictWireShapeMockForShopifyOrderCancel(t *testing.T) {
	srv, state := newStrictShopifyMock(t)
	cases := []struct {
		name, method, path, token, body, contentType string
		status                                       int
	}{
		{"missing access token GET", http.MethodGet, shopifyOrderPath, "", "", "", 401},
		{"missing access token POST", http.MethodPost, shopifyCancelPath, "", shopifyCancelBody, "application/json", 401},
		{"wrong token", http.MethodPost, shopifyCancelPath, "wrong", shopifyCancelBody, "application/json", 401},
		{"wrong read method", http.MethodPost, shopifyOrderPath, shopifyTestToken, "", "", 400},
		{"wrong cancel method", http.MethodGet, shopifyCancelPath, shopifyTestToken, "", "", 400},
		{"wrong order path", http.MethodGet, "/admin/api/2026-10/orders/99.json", shopifyTestToken, "", "", 400},
		{"unknown GET query", http.MethodGet, shopifyOrderPath + "?unknown=1", shopifyTestToken, "", "", 400},
		{"unknown POST query", http.MethodPost, shopifyCancelPath + "?unknown=1", shopifyTestToken, shopifyCancelBody, "application/json", 400},
		{"wrong media type", http.MethodPost, shopifyCancelPath, shopifyTestToken, shopifyCancelBody, "text/plain", 400},
		{"unknown JSON field", http.MethodPost, shopifyCancelPath, shopifyTestToken, `{"reason":"customer","email":false,"extra":true}`, "application/json", 400},
		{"missing reason", http.MethodPost, shopifyCancelPath, shopifyTestToken, `{"email":false}`, "application/json", 400},
		{"missing email", http.MethodPost, shopifyCancelPath, shopifyTestToken, `{"reason":"customer"}`, "application/json", 400},
		{"malformed JSON", http.MethodPost, shopifyCancelPath, shopifyTestToken, `{"reason":`, "application/json", 400},
		{"trailing JSON", http.MethodPost, shopifyCancelPath, shopifyTestToken, shopifyCancelBody + "{}", "application/json", 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Shopify-Access-Token", tc.token)
			req.Header.Set("Content-Type", tc.contentType)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != tc.status {
				t.Fatalf("got %d, want %d", resp.StatusCode, tc.status)
			}
		})
	}
	if cancelled, methods := state.snapshot(); cancelled != nil || len(methods) != 0 {
		t.Fatalf("invalid requests changed order state: %v, %v", cancelled, methods)
	}
}

// Render the production hostname first, assert the actual Shopify endpoint, then
// replace only the origin with httptest. Never pass credentials to a live target.
func shopifyTestManifest(t *testing.T, target string, input map[string]any) *ocs.Manifest {
	t.Helper()
	m, errs := ocs.ValidateFile(filepath.Join("..", "..", "..", "compensators", "shopify", "order_cancel.yaml"))
	if len(errs) != 0 {
		t.Fatalf("invalid Shopify manifest: %v", errs)
	}
	if m.Metadata.Name != "shopify.orders.cancel" || m.Spec.Reversibility != ocs.ReversibilityIrreversible ||
		m.Spec.Compensate != nil || m.Spec.GatePolicy == nil || !m.Spec.GatePolicy.RequireApproval ||
		m.Spec.DriftCheck == nil || m.Spec.DriftCheck.Mode != "strict_cas" ||
		m.Spec.RetryPolicy == nil || m.Spec.RetryPolicy.MaxAttempts != 1 {
		t.Fatalf("expected gated, non-retrying irreversible strict-CAS connector: %+v", m.Spec)
	}
	for _, tc := range []struct {
		op   *ocs.Operation
		path string
	}{
		{m.Spec.Preflight, shopifyOrderPath}, {m.Spec.Forward, shopifyCancelPath},
	} {
		if tc.op == nil || tc.op.TimeoutMs <= 0 {
			t.Fatal("operation requires explicit timeout")
		}
		u, err := runner.RenderTemplate(tc.op.URL, runner.TemplateContext{Input: input})
		if err != nil || u != shopifyTestOrigin+tc.path {
			t.Fatalf("unexpected rendered URL %q: %v", u, err)
		}
		tc.op.URL = target + strings.TrimPrefix(u, shopifyTestOrigin)
	}
	return m
}

func TestShopifyOrderCancelGateAndDrift(t *testing.T) {
	for _, tc := range []struct {
		name  string
		drift bool
	}{{"approved_cancel", false}, {"drift_blocks_cancel", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, state := newStrictShopifyMock(t)
			input := map[string]any{"shop": "test-shop", "order_id": "42", "reason": "customer"}
			m := shopifyTestManifest(t, srv.URL, input)
			store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "shopify.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			if err := store.MigrateUp(ctx); err != nil {
				t.Fatal(err)
			}
			r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{m.Spec.CredentialRef: shopifyTestToken}})
			r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
			rec, err := audit.NewChainRecorder([]byte(strings.Repeat("s", 32)))
			if err != nil {
				t.Fatal(err)
			}
			coord := saga.NewCoordinator(store, rec)
			manifests := map[string]*ocs.Manifest{m.Metadata.Name: m}
			pe, err := policy.NewEngine(&policy.Config{
				APIVersion: "policy.sagad.io/v1alpha1", Version: "verify", DefaultAction: "deny",
				Rules: []policy.Rule{{ID: "shopify-cancel", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
			}, manifests)
			if err != nil {
				t.Fatal(err)
			}
			gateSvc := gate.NewService(gate.Config{}, store, coord)
			exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)
			// Invalid store/path inputs and unknown properties must fail before dispatch.
			for _, bad := range []map[string]any{
				{"shop": "test-shop.evil.example", "order_id": "42", "reason": "customer"},
				{"shop": "test-shop\n", "order_id": "42", "reason": "customer"},
				{"shop": "test-shop", "order_id": "42\n", "reason": "customer"},
				{"shop": "test-shop", "order_id": "42/cancel.json", "reason": "customer"},
				{"shop": "test-shop", "order_id": "42", "reason": "unknown"},
				{"shop": "test-shop", "order_id": "42", "reason": "customer", "extra": true},
			} {
				_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
					RunID: "invalid-shopify", AgentID: "verifier", ToolName: m.Metadata.Name, Input: bad,
				})
				if !errors.Is(err, gateway.ErrPolicyDenied) {
					t.Fatalf("expected invalid input denial for %v, got %v", bad, err)
				}
			}
			_, err = exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID: "shopify-run", AgentID: "verifier", ToolName: m.Metadata.Name, Input: input,
			})
			var ge *gateway.GateError
			if !errors.As(err, &ge) {
				t.Fatalf("expected human approval gate, got %v", err)
			}
			if cancelled, methods := state.snapshot(); cancelled != nil || !reflect.DeepEqual(methods, []string{"GET " + shopifyOrderPath}) {
				t.Fatalf("gate must only preflight: %v / %v", cancelled, methods)
			}
			if tc.drift {
				state.mu.Lock()
				state.updatedAt = "2026-12-30T10:00:30Z"
				state.mu.Unlock()
			}
			err = gateSvc.ApproveStep(ctx, ge.RunID, ge.StepSeq, "operator", "mock approval")
			cancelled, methods := state.snapshot()
			want := []string{"GET " + shopifyOrderPath, "GET " + shopifyOrderPath}
			if tc.drift {
				if !errors.Is(err, runner.ErrDriftDetected) || cancelled != nil {
					t.Fatalf("expected drift to prevent cancellation: %v / %v", err, cancelled)
				}
			} else {
				if err != nil || cancelled == nil {
					t.Fatalf("approved cancellation failed: %v / %v", err, cancelled)
				}
				want = append(want, "POST "+shopifyCancelPath)
				rollback, rbErr := exec.RollbackRun(ctx, ge.RunID, "operator", "mock rollback")
				if rbErr != nil {
					t.Fatal(rbErr)
				}
				if rollback.Status == string(saga.RunCompensated) || len(rollback.Warnings) == 0 {
					t.Fatalf("irreversible cancellation must not be reported as compensated: %+v", rollback)
				}
				if after, calls := state.snapshot(); after != cancelled || !reflect.DeepEqual(calls, methods) {
					t.Fatalf("rollback attempted an undo: %v / %v", after, calls)
				}
			}
			if !reflect.DeepEqual(methods, want) {
				t.Fatalf("requests: %v, want %v", methods, want)
			}
			if err := store.WithTx(ctx, func(tx ledger.Tx) error {
				events, err := tx.ListAuditEvents(ctx, ge.RunID)
				if err != nil {
					return err
				}
				if len(events) == 0 {
					return errors.New("expected audit events")
				}
				for _, event := range events {
					if bytes.Contains(event.PayloadJSON, []byte(shopifyTestToken)) {
						return errors.New("Shopify access token leaked into audit payload")
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
