package verify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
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
	squareTestToken   = "mock-square-token" //nolint:gosec // Test fixture.
	squareVariationID = "GUN7HNQBH7ZRARYZN52E7O4B"
	squareAPIVersion  = "2026-12-16"
	squareObjectPath  = "/v2/catalog/object"
	squareOldAmount   = 500
	squareNewAmount   = 750

	// squareSeed carries fields beyond the price, including a false boolean, an
	// empty string, a null, and characters that JSON encoders like to escape.
	squareSeed = `{
		"type":"ITEM_VARIATION",
		"id":"GUN7HNQBH7ZRARYZN52E7O4B",
		"updated_at":"2026-12-20T10:00:00.000Z",
		"version":1766224800000,
		"is_deleted":false,
		"present_at_all_locations":false,
		"present_at_location_ids":["L1","L2"],
		"custom_attribute_values":{"roast":{"name":"Roast","string_value":"dark & \"bold\" <b>"}},
		"item_variation_data":{
			"item_id":"ITEM1","name":"Large \u00e9","sku":"","upc":null,"ordinal":3,
			"pricing_type":"FIXED_PRICING",
			"price_money":{"amount":500,"currency":"USD"},
			"location_overrides":[{"location_id":"L1","track_inventory":true}],
			"track_inventory":true,"sellable":true,"stockable":false
		}
	}`
)

// squareMockState models Square's upsert: the sent object replaces the stored
// one, so omitted fields are lost, and a stale version is rejected.
type squareMockState struct {
	mu         sync.Mutex
	object     map[string]any
	version    int64
	calls      []string
	keys       []string
	beforePost func(s *squareMockState)
}

func (s *squareMockState) bump() {
	s.version++
	s.object["version"] = json.Number(jsonInt(s.version))
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// snapshot returns a copy of the stored object without server-managed fields.
func (s *squareMockState) snapshot(t *testing.T) (map[string]any, []string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.Marshal(s.object)
	if err != nil {
		t.Fatal(err)
	}
	obj := decodeSquareObject(t, string(b))
	delete(obj, "version")
	return obj, slices.Clone(s.calls)
}

func (s *squareMockState) rename(name string) {
	s.object["item_variation_data"].(map[string]any)["name"] = name
	s.bump()
}

func decodeSquareObject(t *testing.T, raw string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func newStrictSquareMock(t *testing.T) (*httptest.Server, *squareMockState) {
	t.Helper()
	state := &squareMockState{object: decodeSquareObject(t, squareSeed), version: 1766224800000}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		state.calls = append(state.calls, r.Method)

		if r.Header.Get("Authorization") != "Bearer "+squareTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Square-Version") != squareAPIVersion || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		responseKey := "object"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == squareObjectPath+"/"+squareVariationID:
			if body, err := io.ReadAll(r.Body); err != nil || len(body) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		case r.Method == http.MethodPost && r.URL.Path == squareObjectPath:
			if state.beforePost != nil {
				state.beforePost(state)
			}
			if !state.upsert(r) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			responseKey = "catalog_object"
		case r.URL.Path == squareObjectPath || r.URL.Path == squareObjectPath+"/"+squareVariationID:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{responseKey: state.object})
	}))
	t.Cleanup(server.Close)
	return server, state
}

// upsert applies a request body, reporting false when Square would reject it.
func (s *squareMockState) upsert(r *http.Request) bool {
	if r.Header.Get("Content-Type") != "application/json" {
		return false
	}
	var payload struct {
		IdempotencyKey string         `json:"idempotency_key"`
		Object         map[string]any `json:"object"`
	}
	dec := json.NewDecoder(r.Body)
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if dec.Decode(&payload) != nil || dec.Decode(new(any)) != io.EOF {
		return false
	}
	if payload.IdempotencyKey == "" || len(payload.IdempotencyKey) > 128 {
		return false
	}
	obj := payload.Object
	if obj["id"] != squareVariationID || obj["type"] != "ITEM_VARIATION" ||
		obj["version"] != json.Number(jsonInt(s.version)) {
		return false
	}
	data, ok := obj["item_variation_data"].(map[string]any)
	if !ok {
		return false
	}
	price, ok := data["price_money"].(map[string]any)
	if !ok || len(price) != 2 || price["currency"] != "USD" {
		return false
	}
	amount, ok := price["amount"].(json.Number)
	if !ok {
		return false
	}
	if n, err := amount.Int64(); err != nil || n < 0 {
		return false
	}
	s.keys = append(s.keys, payload.IdempotencyKey)
	s.object = obj
	s.bump()
	return true
}

func newSquareTestRuntime(t *testing.T, targetURL string) (*ocs.Manifest, *ledger.SQLiteStore, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	m, errs := ocs.ValidateFile(filepath.Join("..", "..", "..", "compensators",
		"square", "item_variation_price_update.yaml"))
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}
	m = cloneManifestWithTarget(m, targetURL)

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "square.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}

	r := runner.NewRunner(runner.MapSecretProvider{
		Values: map[string]string{m.Spec.CredentialRef: squareTestToken},
	})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(
		runner.HTTPDriverConfig{AllowPrivateNetwork: true},
	))
	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{m.Metadata.Name: m}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules: []policy.Rule{{
			ID:     "square-item-variation-price",
			Tool:   m.Metadata.Name,
			Action: policy.ActionAllow,
		}},
	}, manifests)
	if err != nil {
		t.Fatal(err)
	}
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	return m, store, gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)
}

func squareCall(m *ocs.Manifest, runID string, amount int) gateway.CallRequest {
	return gateway.CallRequest{
		RunID:    runID,
		AgentID:  "verifier",
		ToolName: m.Metadata.Name,
		Input:    map[string]any{"variation_id": squareVariationID, "amount": amount},
	}
}

func TestSquareManifestInvariants(t *testing.T) {
	m, _, _ := newSquareTestRuntime(t, "http://127.0.0.1")
	for name, op := range map[string]*ocs.Operation{
		"preflight": m.Spec.Preflight, "forward": m.Spec.Forward, "compensate": m.Spec.Compensate,
	} {
		if op == nil || op.TimeoutMs <= 0 {
			t.Errorf("%s needs an explicit positive timeoutMs: %+v", name, op)
		}
	}
	if m.Spec.DriftCheck == nil || m.Spec.DriftCheck.Mode != "strict_cas" {
		t.Errorf("expected strict_cas driftCheck: %+v", m.Spec.DriftCheck)
	}
	if m.Spec.Audit == nil || !slices.Contains(m.Spec.Audit.RedactFields, "$.headers.Authorization") {
		t.Errorf("expected Authorization redaction: %+v", m.Spec.Audit)
	}
}

func TestSquareWireContract(t *testing.T) {
	const (
		auth = "Bearer " + squareTestToken
		get  = squareObjectPath + "/" + squareVariationID
	)
	body := func(version, price, extra string) string {
		return `{"idempotency_key":"k","object":{"type":"ITEM_VARIATION","id":"` + squareVariationID +
			`","version":` + version + `,"item_variation_data":{"price_money":` + price + `}}` + extra + `}`
	}
	const current, price = "1766224800000", `{"amount":750,"currency":"USD"}`

	cases := []struct {
		name, method, path, auth, version, body string
		want                                    int
	}{
		{"missing_auth", "GET", get, "", squareAPIVersion, "", 401},
		{"wrong_auth", "GET", get, "Bearer wrong", squareAPIVersion, "", 401},
		{"missing_api_version", "GET", get, auth, "", "", 400},
		{"unknown_object", "GET", squareObjectPath + "/unknown", auth, squareAPIVersion, "", 404},
		{"unexpected_query", "GET", get + "?a=b", auth, squareAPIVersion, "", 400},
		{"unexpected_method", "PUT", squareObjectPath, auth, squareAPIVersion, "", 405},
		{"invalid_json", "POST", squareObjectPath, auth, squareAPIVersion, "{", 400},
		{"unknown_field", "POST", squareObjectPath, auth, squareAPIVersion, body(current, price, `,"extra":true`), 400},
		{"missing_idempotency_key", "POST", squareObjectPath, auth, squareAPIVersion,
			strings.Replace(body(current, price, ""), `"k"`, `""`, 1), 400},
		{"stale_version", "POST", squareObjectPath, auth, squareAPIVersion, body("1", price, ""), 400},
		{"string_amount", "POST", squareObjectPath, auth, squareAPIVersion,
			body(current, `{"amount":"750","currency":"USD"}`, ""), 400},
		{"get_object", "GET", get, auth, squareAPIVersion, "", 200},
		{"upsert_object", "POST", squareObjectPath, auth, squareAPIVersion, body(current, price, ""), 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := newStrictSquareMock(t)
			req, err := http.NewRequestWithContext(context.Background(), tc.method,
				server.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", tc.auth)
			req.Header.Set("Square-Version", tc.version)
			req.Header.Set("Content-Type", "application/json")
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("got HTTP %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestSquareRollbackAndDrift(t *testing.T) {
	cases := []struct {
		name   string
		amount int
		// drift edits the object after forward commits.
		drift func(s *squareMockState)
		// race edits the object between the drift check and the undo write.
		race      func(s *squareMockState)
		wantCalls []string
		wantOK    bool
	}{
		{name: "successful_rollback", amount: squareNewAmount,
			wantCalls: []string{"GET", "POST", "GET", "POST"}, wantOK: true},
		{name: "free_item", amount: 0,
			wantCalls: []string{"GET", "POST", "GET", "POST"}, wantOK: true},
		{name: "drift_in_other_field", amount: squareNewAmount,
			drift:     func(s *squareMockState) { s.rename("Renamed") },
			wantCalls: []string{"GET", "POST", "GET"}},
		{name: "drift_with_same_values", amount: squareNewAmount,
			drift:     func(s *squareMockState) { s.bump() },
			wantCalls: []string{"GET", "POST", "GET"}},
		{name: "edit_after_drift_check", amount: squareNewAmount,
			race:      func(s *squareMockState) { s.rename("Renamed") },
			wantCalls: []string{"GET", "POST", "GET", "POST"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, state := newStrictSquareMock(t)
			m, store, exec := newSquareTestRuntime(t, server.URL)
			ctx := context.Background()
			runID := "square-" + tc.name
			original, _ := state.snapshot(t)

			res, err := exec.ExecuteToolCall(ctx, squareCall(m, runID, tc.amount))
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}

			// Forward must change the amount and nothing else.
			want := decodeSquareObject(t, squareSeed)
			delete(want, "version")
			want["item_variation_data"].(map[string]any)["price_money"].(map[string]any)["amount"] =
				json.Number(jsonInt(int64(tc.amount)))
			if got, _ := state.snapshot(t); !reflect.DeepEqual(got, want) {
				t.Fatalf("forward altered other fields:\n got %v\nwant %v", got, want)
			}

			state.mu.Lock()
			if tc.drift != nil {
				tc.drift(state)
			}
			state.beforePost = tc.race
			state.mu.Unlock()
			beforeUndo, _ := state.snapshot(t)

			rb, err := exec.RollbackRun(ctx, runID, "verifier", "test rollback")
			if err != nil {
				t.Fatal(err)
			}
			got, calls := state.snapshot(t)
			if !slices.Equal(calls, tc.wantCalls) {
				t.Fatalf("unexpected calls: got %v, want %v", calls, tc.wantCalls)
			}

			if tc.wantOK {
				if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
					t.Fatalf("rollback failed: %+v", rb)
				}
				if !reflect.DeepEqual(got, original) {
					t.Fatalf("object not fully restored:\n got %v\nwant %v", got, original)
				}
				if len(state.keys) != 2 || state.keys[0] == state.keys[1] {
					t.Fatalf("expected distinct idempotency keys, got %v", state.keys)
				}
			} else {
				if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount != 1 {
					t.Fatalf("expected a refused undo and DLQ entry: %+v", rb)
				}
				if tc.race != nil {
					beforeUndo["item_variation_data"].(map[string]any)["name"] = "Renamed"
				}
				if !reflect.DeepEqual(got, beforeUndo) {
					t.Fatalf("undo overwrote an external edit:\n got %v\nwant %v", got, beforeUndo)
				}
			}

			assertSquareTokenRedacted(t, store, runID)
		})
	}
}

func assertSquareTokenRedacted(t *testing.T, store *ledger.SQLiteStore, runID string) {
	t.Helper()
	ctx := context.Background()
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
		if strings.Contains(string(ev.PayloadJSON), squareTestToken) {
			t.Fatal("credential leaked into audit records")
		}
	}
}

func TestSquareForwardRejectsConcurrentEdit(t *testing.T) {
	server, state := newStrictSquareMock(t)
	m, _, exec := newSquareTestRuntime(t, server.URL)
	state.beforePost = func(s *squareMockState) { s.rename("Renamed") }

	res, err := exec.ExecuteToolCall(context.Background(), squareCall(m, "square-forward-race", squareNewAmount))
	if err == nil && res != nil && res.State == saga.StateCommitted {
		t.Fatal("forward committed over a concurrent edit")
	}
	got, _ := state.snapshot(t)
	data := got["item_variation_data"].(map[string]any)
	if data["name"] != "Renamed" ||
		data["price_money"].(map[string]any)["amount"] != json.Number(jsonInt(squareOldAmount)) {
		t.Fatalf("concurrent edit was overwritten: %v", data)
	}
}

func TestSquareMalformedPreflight(t *testing.T) {
	object := func(version, data string) string {
		return `{"object":{"type":"ITEM_VARIATION","id":"` + squareVariationID + `",` + version +
			`"item_variation_data":` + data + `}}`
	}
	const version, priced = `"version":5,`, `{"price_money":{"amount":500,"currency":"USD"}}`
	cases := []struct{ name, body string }{
		{"missing_object", `{}`},
		{"null_object", `{"object":null}`},
		{"not_a_variation", `{"object":{"type":"ITEM","id":"X","version":5,"item_data":{}}}`},
		{"missing_version", object("", priced)},
		{"null_version", object(`"version":null,`, priced)},
		{"variable_pricing", object(version, `{"pricing_type":"VARIABLE_PRICING"}`)},
		{"null_price", object(version, `{"price_money":null}`)},
		{"missing_amount", object(version, `{"price_money":{"currency":"USD"}}`)},
		{"null_amount", object(version, `{"price_money":{"amount":null,"currency":"USD"}}`)},
		{"missing_currency", object(version, `{"price_money":{"amount":500}}`)},
		{"null_currency", object(version, `{"price_money":{"amount":500,"currency":null}}`)},
		{"empty_currency", object(version, `{"price_money":{"amount":500,"currency":""}}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			posts := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					mu.Lock()
					posts++
					mu.Unlock()
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(server.Close)
			m, _, exec := newSquareTestRuntime(t, server.URL)

			res, err := exec.ExecuteToolCall(context.Background(), squareCall(m, "square-"+tc.name, squareNewAmount))
			mu.Lock()
			defer mu.Unlock()
			if posts != 0 {
				t.Fatalf("sent %d writes without a restorable snapshot", posts)
			}
			if err == nil && res != nil && res.State == saga.StateCommitted {
				t.Fatal("invalid preflight resulted in a committed step")
			}
		})
	}
}
