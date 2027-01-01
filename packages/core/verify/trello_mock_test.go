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
	trelloTestToken = "mock-trello-token" //nolint:gosec // Test fixture.
	trelloCardID    = "aaaaaaaaaaaaaaaaaaaaaaaa"
	trelloOldList   = "bbbbbbbbbbbbbbbbbbbbbbbb"
	trelloNewList   = "cccccccccccccccccccccccc"
	trelloOtherList = "dddddddddddddddddddddddd"
)

type trelloMockState struct {
	mu    sync.Mutex
	list  string
	calls []string
}

func (s *trelloMockState) snapshot() (string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.list, append([]string(nil), s.calls...)
}

func (s *trelloMockState) externalMove(list string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = list
}

func newStrictTrelloMock(t *testing.T) (*httptest.Server, *trelloMockState) {
	t.Helper()
	state := &trelloMockState{list: trelloOldList}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()

		state.calls = append(state.calls, r.Method)

		if r.Header.Get("Authorization") != "Bearer "+trelloTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		if r.URL.Path != "/1/cards/"+trelloCardID {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			if len(q) != 1 || !slices.Equal(q["fields"], []string{"id,idList"}) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			body, err := io.ReadAll(r.Body)
			if err != nil || len(body) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

		case http.MethodPut:
			if r.URL.RawQuery != "" ||
				r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			var payload struct {
				ListID string `json:"idList"`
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

			if payload.ListID != trelloOldList &&
				payload.ListID != trelloNewList &&
				payload.ListID != trelloOtherList {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			state.list = payload.ListID

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":     trelloCardID,
			"idList": state.list,
		})
	}))

	t.Cleanup(server.Close)
	return server, state
}

func newTrelloTestRuntime(t *testing.T, targetURL string) (
	*ocs.Manifest, *ledger.SQLiteStore, *gateway.Executor,
) {
	t.Helper()

	ctx := context.Background()
	path := filepath.Join("..", "..", "..", "compensators",
		"trello", "card_move.yaml")

	m, errs := ocs.ValidateFile(path)
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}

	m = cloneManifestWithTarget(m, targetURL)

	store, err := ledger.NewSQLiteStore(
		ctx, filepath.Join(t.TempDir(), "trello.db"),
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
			m.Spec.CredentialRef: trelloTestToken,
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
			ID:     "trello-card-move",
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

func TestTrelloWireContract(t *testing.T) {
	server, _ := newStrictTrelloMock(t)
	path := "/1/cards/" + trelloCardID
	auth := "Bearer " + trelloTestToken

	cases := []struct {
		name, method, path, auth, contentType, body string
		want                                        int
	}{
		{"missing_auth", "GET", path, "", "", "", 401},
		{"wrong_auth", "GET", path, "Bearer wrong", "", "", 401},
		{"unknown_card", "GET", "/1/cards/unknown", auth, "", "", 404},
		{"missing_fields", "GET", path, auth, "", "", 400},
		{"unexpected_method", "POST", path, auth, "", "", 405},
		{"invalid_json", "PUT", path, auth, "application/json", "{", 400},
		{"unknown_field", "PUT", path, auth, "application/json",
			`{"idList":"` + trelloNewList + `","extra":true}`, 400},
		{"get_card", "GET", path + "?fields=id,idList", auth, "", "", 200},
		{"move_card", "PUT", path, auth, "application/json",
			`{"idList":"` + trelloNewList + `"}`, 200},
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

func TestTrelloRollbackAndDrift(t *testing.T) {
	for _, drift := range []bool{false, true} {
		name := "successful_rollback"
		if drift {
			name = "external_drift"
		}

		t.Run(name, func(t *testing.T) {
			server, state := newStrictTrelloMock(t)
			m, store, exec := newTrelloTestRuntime(t, server.URL)

			ctx := context.Background()
			runID := "trello-" + name

			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:    runID,
				AgentID:  "verifier",
				ToolName: m.Metadata.Name,
				Input: map[string]any{
					"card_id": trelloCardID,
					"list_id": trelloNewList,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}

			list, calls := state.snapshot()
			if list != trelloNewList {
				t.Fatalf("card was not moved: %s", list)
			}
			if !slices.Equal(calls, []string{"GET", "PUT"}) {
				t.Fatalf("unexpected forward calls: %v", calls)
			}

			if drift {
				state.externalMove(trelloOtherList)
			}

			rb, err := exec.RollbackRun(ctx, runID,
				"verifier", "test rollback")
			if err != nil {
				t.Fatal(err)
			}

			list, calls = state.snapshot()

			if drift {
				if rb.Status != string(saga.RunPartiallyCompensated) ||
					rb.DlqCount != 1 {
					t.Fatalf("expected drift failure and DLQ entry: %+v", rb)
				}
				if list != trelloOtherList ||
					!slices.Equal(calls, []string{"GET", "PUT", "GET"}) {
					t.Fatalf("unsafe rollback: list=%s calls=%v", list, calls)
				}
			} else {
				if rb.Status != string(saga.RunCompensated) ||
					rb.DlqCount != 0 {
					t.Fatalf("rollback failed: %+v", rb)
				}
				if list != trelloOldList ||
					!slices.Equal(calls, []string{"GET", "PUT", "GET", "PUT"}) {
					t.Fatalf("unexpected rollback: list=%s calls=%v", list, calls)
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
				if strings.Contains(string(ev.PayloadJSON), trelloTestToken) {
					t.Fatal("credential leaked into audit records")
				}
			}
		})
	}
}

func TestTrelloMalformedPreflight(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"missing_list", `{"id":"` + trelloCardID + `"}`},
		{"null_list", `{"idList":null}`},
		{"empty_list", `{"idList":""}`},
		{"numeric_list", `{"idList":42}`},
		{"boolean_list", `{"idList":false}`},
		{"object_list", `{"idList":{}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			putCalls := 0

			server := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")

					switch r.Method {
					case http.MethodGet:
						_, _ = io.WriteString(w, tc.body)
					case http.MethodPut:
						mu.Lock()
						putCalls++
						mu.Unlock()

						_ = json.NewEncoder(w).Encode(map[string]any{
							"id":     trelloCardID,
							"idList": trelloNewList,
						})
					default:
						w.WriteHeader(http.StatusMethodNotAllowed)
					}
				},
			))
			t.Cleanup(server.Close)

			m, _, exec := newTrelloTestRuntime(t, server.URL)

			res, err := exec.ExecuteToolCall(
				context.Background(), gateway.CallRequest{
					RunID:    "malformed-" + tc.name,
					AgentID:  "verifier",
					ToolName: m.Metadata.Name,
					Input: map[string]any{
						"card_id": trelloCardID,
						"list_id": trelloNewList,
					},
				},
			)

			mu.Lock()
			count := putCalls
			mu.Unlock()

			if count != 0 {
				t.Fatalf("unsafe forward operation: %d PUT calls", count)
			}

			if err == nil && res != nil &&
				res.State == saga.StateCommitted {
				t.Fatal("invalid preflight resulted in committed step")
			}
		})
	}
}
