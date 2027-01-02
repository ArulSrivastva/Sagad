package verify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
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
	hubspotTestToken  = "mock-hubspot-token" //nolint:gosec // Test fixture.
	hubspotDealID     = "42"
	hubspotOldStage   = "appointmentscheduled"
	hubspotNewStage   = "closedwon"
	hubspotOtherStage = "closedlost"
)

type hubspotMockState struct {
	mu    sync.Mutex
	stage string
	calls []string
}

func (s *hubspotMockState) snapshot() (string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stage, append([]string(nil), s.calls...)
}

func (s *hubspotMockState) externalStageChange(stage string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stage = stage
}

func newStrictHubSpotMock(t *testing.T) (*httptest.Server, *hubspotMockState) {
	t.Helper()
	state := &hubspotMockState{stage: hubspotOldStage}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()

		state.calls = append(state.calls, r.Method)

		if r.Header.Get("Authorization") != "Bearer "+hubspotTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		if r.URL.Path != "/crm/v3/objects/deals/"+hubspotDealID {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			if len(q) != 1 || !slices.Equal(q["properties"], []string{"dealstage"}) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			body, err := io.ReadAll(r.Body)
			if err != nil || len(body) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

		case http.MethodPatch:
			if r.URL.RawQuery != "" ||
				r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			var payload struct {
				Properties struct {
					DealStage string `json:"dealstage"`
				} `json:"properties"`
			}

			decoder := json.NewDecoder(r.Body)
			decoder.DisallowUnknownFields()

			if err := decoder.Decode(&payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			if err := decoder.Decode(new(any)); err != io.EOF {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			if payload.Properties.DealStage != hubspotOldStage &&
				payload.Properties.DealStage != hubspotNewStage &&
				payload.Properties.DealStage != hubspotOtherStage {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			state.stage = payload.Properties.DealStage

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         hubspotDealID,
			"properties": map[string]any{"dealstage": state.stage},
		})
	}))

	t.Cleanup(server.Close)
	return server, state
}

func newHubSpotTestRuntime(t *testing.T, targetURL string) (
	*ocs.Manifest, *ledger.SQLiteStore, *gateway.Executor,
) {
	t.Helper()

	ctx := context.Background()
	path := filepath.Join("..", "..", "..", "compensators",
		"hubspot", "deal_update_stage.yaml")

	m, errs := ocs.ValidateFile(path)
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}

	m = cloneManifestWithTarget(m, targetURL)

	store, err := ledger.NewSQLiteStore(
		ctx, filepath.Join(t.TempDir(), "hubspot.db"),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}

	r := runner.NewRunner(runner.MapSecretProvider{
		Values: map[string]string{
			m.Spec.CredentialRef: hubspotTestToken,
		},
	})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(
		runner.HTTPDriverConfig{AllowPrivateNetwork: true},
	))

	rec, err := audit.NewChainRecorder(
		[]byte(strings.Repeat("t", 32)),
	)
	if err != nil {
		t.Fatal(err)
	}

	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{
		m.Metadata.Name: m,
	}

	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules: []policy.Rule{{
			ID:     "hubspot-deal-update-stage",
			Tool:   m.Metadata.Name,
			Action: policy.ActionAllow,
		}},
	}, manifests)
	if err != nil {
		t.Fatal(err)
	}

	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(
		store, coord, pe, r, gateSvc, manifests,
	)

	return m, store, exec
}

func TestHubSpotWireContract(t *testing.T) {
	server, _ := newStrictHubSpotMock(t)
	path := "/crm/v3/objects/deals/" + hubspotDealID
	auth := "Bearer " + hubspotTestToken

	cases := []struct {
		name, method, path, auth, contentType, body string
		want                                        int
	}{
		{"missing_auth", "GET", path, "", "", "", 401},
		{"wrong_auth", "GET", path, "Bearer wrong", "", "", 401},
		{"unknown_deal", "GET", "/crm/v3/objects/deals/unknown", auth, "", "", 404},
		{"missing_properties", "GET", path, auth, "", "", 400},
		{"unexpected_method", "POST", path, auth, "", "", 405},
		{"invalid_json", "PATCH", path, auth, "application/json", "{", 400},
		{"unknown_field", "PATCH", path, auth, "application/json",
			`{"properties":{"dealstage":"` + hubspotNewStage + `","extra":true}}`, 400},

		{"unexpected_query", "GET", path + "?properties=dealstage&extra=true", auth, "", "", 400},
		{"patch_query", "PATCH", path + "?properties=dealstage", auth, "application/json", `{"properties":{"dealstage":"closedwon"}}`, 400},
		{"wrong_content_type", "PATCH", path, auth, "text/plain", `{"properties":{"dealstage":"closedwon"}}`, 400},
		{"wrong_json_shape", "PATCH", path, auth, "application/json", `{"dealstage":"closedwon"}`, 400},
		{"get_deal", "GET", path + "?properties=dealstage", auth, "", "", 200},
		{"update_deal_stage", "PATCH", path, auth, "application/json",
			`{"properties":{"dealstage":"` + hubspotNewStage + `"}}`, 200},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(
				context.Background(), tc.method,
				server.URL+tc.path, strings.NewReader(tc.body),
			)
			if err != nil {
				t.Fatal(err)
			}

			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}

			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()

			if resp.StatusCode != tc.want {
				t.Fatalf("got HTTP %d, want %d",
					resp.StatusCode, tc.want)
			}
		})
	}
}

func TestHubSpotRollbackAndDrift(t *testing.T) {
	for _, drift := range []bool{false, true} {
		name := "successful_rollback"
		if drift {
			name = "external_drift"
		}

		t.Run(name, func(t *testing.T) {
			server, state := newStrictHubSpotMock(t)
			m, store, exec := newHubSpotTestRuntime(t, server.URL)

			ctx := context.Background()
			runID := "hubspot-" + name

			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:    runID,
				AgentID:  "verifier",
				ToolName: m.Metadata.Name,
				Input: map[string]any{
					"deal_id":   hubspotDealID,
					"dealstage": hubspotNewStage,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}

			stage, calls := state.snapshot()
			if stage != hubspotNewStage {
				t.Fatalf("deal stage was not updated: %s", stage)
			}
			if !slices.Equal(calls, []string{"GET", "PATCH"}) {
				t.Fatalf("unexpected forward calls: %v", calls)
			}

			if drift {
				state.externalStageChange(hubspotOtherStage)
			}

			rb, err := exec.RollbackRun(ctx, runID,
				"verifier", "test rollback")
			if err != nil {
				t.Fatal(err)
			}

			stage, calls = state.snapshot()

			if drift {
				if rb.Status != string(saga.RunPartiallyCompensated) ||
					rb.DlqCount != 1 {
					t.Fatalf("expected drift failure and DLQ entry: %+v", rb)
				}
				if stage != hubspotOtherStage ||
					!slices.Equal(calls, []string{"GET", "PATCH", "GET"}) {
					t.Fatalf("unsafe rollback: stage=%s calls=%v", stage, calls)
				}
			} else {
				if rb.Status != string(saga.RunCompensated) ||
					rb.DlqCount != 0 {
					t.Fatalf("rollback failed: %+v", rb)
				}
				if stage != hubspotOldStage ||
					!slices.Equal(calls, []string{"GET", "PATCH", "GET", "PATCH"}) {
					t.Fatalf("unexpected rollback: stage=%s calls=%v", stage, calls)
				}
			}

			var events []*ledger.AuditEvent
			if err := store.WithTx(ctx, func(tx ledger.Tx) error {
				var txErr error
				events, txErr = tx.ListAuditEvents(ctx, runID)
				return txErr
			}); err != nil {
				t.Fatal(err)
			}

			if len(events) == 0 {
				t.Fatal("expected audit events")
			}

			for _, ev := range events {
				if strings.Contains(string(ev.PayloadJSON), hubspotTestToken) {
					t.Fatal("credential leaked into audit records")
				}
			}
		})
	}
}

func TestHubSpotMalformedPreflight(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"missing_stage", `{"id":"` + hubspotDealID + `"}`},
		{"null_stage", `{"properties":{"dealstage":null}}`},
		{"empty_stage", `{"properties":{"dealstage":""}}`},
		{"numeric_stage", `{"properties":{"dealstage":42}}`},
		{"boolean_stage", `{"properties":{"dealstage":false}}`},
		{"object_stage", `{"properties":{"dealstage":{}}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			patchCalls := 0

			server := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")

					switch r.Method {
					case http.MethodGet:
						_, _ = io.WriteString(w, tc.body)
					case http.MethodPatch:
						mu.Lock()
						patchCalls++
						mu.Unlock()

						_ = json.NewEncoder(w).Encode(map[string]any{
							"id":         hubspotDealID,
							"properties": map[string]any{"dealstage": hubspotNewStage},
						})
					default:
						w.WriteHeader(http.StatusMethodNotAllowed)
					}
				},
			))
			t.Cleanup(server.Close)

			m, _, exec := newHubSpotTestRuntime(t, server.URL)

			res, err := exec.ExecuteToolCall(
				context.Background(), gateway.CallRequest{
					RunID:    "malformed-" + tc.name,
					AgentID:  "verifier",
					ToolName: m.Metadata.Name,
					Input: map[string]any{
						"deal_id":   hubspotDealID,
						"dealstage": hubspotNewStage,
					},
				},
			)

			mu.Lock()
			count := patchCalls
			mu.Unlock()

			if count != 0 {
				t.Fatalf("unsafe forward operation: %d PATCH calls", count)
			}

			if err == nil && res != nil &&
				res.State == saga.StateCommitted {
				t.Fatal("invalid preflight resulted in committed step")
			}
		})
	}
}
