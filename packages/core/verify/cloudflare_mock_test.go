package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	cloudflareTestToken  = "mock-cloudflare-token" //nolint:gosec // Test fixture.
	cloudflareZoneID     = "11111111111111111111111111111111"
	cloudflareRecordID   = "22222222222222222222222222222222"
	cloudflareOldIP      = "198.51.100.10"
	cloudflareNewIP      = "203.0.113.20"
	cloudflareOtherIP    = "192.0.2.30"
	cloudflareRecordPath = "/client/v4/zones/" + cloudflareZoneID + "/dns_records/" + cloudflareRecordID
)

type cloudflareDNSState struct {
	mu         sync.Mutex
	content    string
	ttl        int
	proxied    bool
	modifiedOn time.Time
	calls      []string
}

func (s *cloudflareDNSState) snapshot() (content string, ttl int, proxied bool, calls []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.content, s.ttl, s.proxied, append([]string(nil), s.calls...)
}

func (s *cloudflareDNSState) externalUpdate(content string, ttl int, proxied bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.content = content
	s.ttl = ttl
	s.proxied = proxied
	s.modifiedOn = s.modifiedOn.Add(time.Second)
}

func isValidCloudflareTTL(ttl int) bool {
	return ttl == 1 || (ttl >= 60 && ttl <= 86400)
}

func newStrictCloudflareMock(t *testing.T, initContent string, initTTL int, initProxied bool) (*httptest.Server, *cloudflareDNSState) {
	t.Helper()
	state := &cloudflareDNSState{
		content:    initContent,
		ttl:        initTTL,
		proxied:    initProxied,
		modifiedOn: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC),
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()

		state.calls = append(state.calls, r.Method)

		if r.Header.Get("Authorization") != "Bearer "+cloudflareTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		if r.URL.Path != cloudflareRecordPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		if r.URL.RawQuery != "" || r.Header.Get("Accept") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		switch r.Method {
		case http.MethodGet:
			body, err := io.ReadAll(r.Body)
			if err != nil || len(body) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

		case http.MethodPatch:
			if r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			rawBody, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			var payload struct {
				Content *string `json:"content"`
				TTL     *int    `json:"ttl"`
				Proxied *bool   `json:"proxied"`
			}
			dec := json.NewDecoder(strings.NewReader(string(rawBody)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if err := dec.Decode(new(any)); err != io.EOF {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if payload.Content == nil || strings.TrimSpace(*payload.Content) == "" ||
				payload.TTL == nil || !isValidCloudflareTTL(*payload.TTL) ||
				payload.Proxied == nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			state.content = *payload.Content
			state.ttl = *payload.TTL
			state.proxied = *payload.Proxied
			state.modifiedOn = state.modifiedOn.Add(time.Second)

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success":  true,
			"errors":   []any{},
			"messages": []any{},
			"result": map[string]any{
				"id":          cloudflareRecordID,
				"zone_id":     cloudflareZoneID,
				"name":        "api.example.com",
				"type":        "A",
				"content":     state.content,
				"ttl":         state.ttl,
				"proxied":     state.proxied,
				"modified_on": state.modifiedOn.Format("2006-01-02T15:04:05.000000Z"),
			},
		})
	}))

	t.Cleanup(server.Close)
	return server, state
}

func loadCloudflareManifest(t *testing.T) *ocs.Manifest {
	t.Helper()
	path := filepath.Join("..", "..", "..", "compensators", "cloudflare", "dns_record_update.yaml")
	m, errs := ocs.ValidateFile(path)
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}
	return m
}

func newCloudflareTestRuntime(t *testing.T, targetURL string) (*ocs.Manifest, *ledger.SQLiteStore, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	m := cloneManifestWithTarget(loadCloudflareManifest(t), targetURL)
	if m.Spec.UndoPreflight != nil {
		up := *m.Spec.UndoPreflight
		up.URL = strings.Replace(up.URL, "https://api.cloudflare.com", targetURL, 1)
		m.Spec.UndoPreflight = &up
	}

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "cloudflare.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}

	r := runner.NewRunner(runner.MapSecretProvider{
		Values: map[string]string{
			m.Spec.CredentialRef: cloudflareTestToken,
		},
	})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(
		runner.HTTPDriverConfig{AllowPrivateNetwork: true},
	))

	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("c", 32)))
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
			ID:     "cloudflare-dns-record-update",
			Tool:   m.Metadata.Name,
			Action: policy.ActionAllow,
		}},
	}, manifests)
	if err != nil {
		t.Fatal(err)
	}

	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)
	return m, store, exec
}

func TestCloudflareManifestInvariants(t *testing.T) {
	m := loadCloudflareManifest(t)

	if m.Spec.Reversibility != ocs.ReversibilityReversible {
		t.Fatalf("expected reversibility=reversible, got %q", m.Spec.Reversibility)
	}
	if m.Spec.Driver != ocs.DriverHTTP {
		t.Fatalf("expected driver=http, got %q", m.Spec.Driver)
	}
	if m.Spec.CredentialRef != "secret://cloudflare/api_token" {
		t.Fatalf("unexpected credentialRef: %q", m.Spec.CredentialRef)
	}
	if m.Spec.Preflight == nil || m.Spec.Preflight.TimeoutMs <= 0 {
		t.Fatalf("expected explicit positive timeoutMs on preflight: %+v", m.Spec.Preflight)
	}
	if m.Spec.Forward == nil || m.Spec.Forward.TimeoutMs <= 0 {
		t.Fatalf("expected explicit positive timeoutMs on forward: %+v", m.Spec.Forward)
	}
	if m.Spec.Compensate == nil || m.Spec.Compensate.TimeoutMs <= 0 {
		t.Fatalf("expected explicit positive timeoutMs on compensate: %+v", m.Spec.Compensate)
	}
	if m.Spec.DriftCheck == nil || m.Spec.DriftCheck.Mode != "strict_cas" || strings.TrimSpace(m.Spec.DriftCheck.Expression) == "" {
		t.Fatalf("expected strict_cas driftCheck with non-empty expression: %+v", m.Spec.DriftCheck)
	}
	if m.Spec.Audit == nil || !slices.Contains(m.Spec.Audit.RedactFields, "$.headers.Authorization") {
		t.Fatalf("expected audit.redactFields to include $.headers.Authorization: %+v", m.Spec.Audit)
	}
	if m.Spec.UndoPreflight == nil || m.Spec.UndoPreflight.TimeoutMs <= 0 || m.Spec.UndoPreflight.Method != http.MethodGet {
		t.Fatalf("expected GET undo_preflight with explicit positive timeoutMs: %+v", m.Spec.UndoPreflight)
	}
	if m.Spec.ReversibilityGuard == nil || m.Spec.ReversibilityGuard.Condition != "preflight.prior_proxied != null" || m.Spec.ReversibilityGuard.OnViolation != "route_dlq" {
		t.Fatalf("unexpected reversibilityGuard: %+v", m.Spec.ReversibilityGuard)
	}
}

func TestCloudflareTTLInputSchema(t *testing.T) {
	m := loadCloudflareManifest(t)
	rawSchema, err := json.Marshal(m.Spec.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(rawSchema)))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	const id = "https://sagad.io/test/cloudflare-input.json"
	if err := c.AddResource(id, doc); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile(id)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		ttl  any
		want bool
	}{
		{"auto_1", float64(1), true},
		{"min_60", float64(60), true},
		{"standard_300", float64(300), true},
		{"max_86400", float64(86400), true},
		{"zero", float64(0), false},
		{"negative", float64(-1), false},
		{"below_60_two", float64(2), false},
		{"below_60_fifty_nine", float64(59), false},
		{"above_86400", float64(86401), false},
		{"fractional", float64(60.5), false},
		{"string_ttl", "300", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			instance := map[string]any{
				"zone_id":   cloudflareZoneID,
				"record_id": cloudflareRecordID,
				"content":   cloudflareNewIP,
				"ttl":       tc.ttl,
				"proxied":   true,
			}
			raw, err := json.Marshal(instance)
			if err != nil {
				t.Fatal(err)
			}
			val, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
			if err != nil {
				t.Fatal(err)
			}
			err = schema.Validate(val)
			got := err == nil
			if got != tc.want {
				t.Fatalf("ttl=%v valid=%v, want %v (err=%v)", tc.ttl, got, tc.want, err)
			}
		})
	}
}

func TestCloudflareWireContract(t *testing.T) {
	server, _ := newStrictCloudflareMock(t, cloudflareOldIP, 300, false)
	auth := "Bearer " + cloudflareTestToken

	cases := []struct {
		name        string
		method      string
		path        string
		auth        string
		accept      string
		contentType string
		body        string
		want        int
	}{
		{"missing_auth", http.MethodGet, cloudflareRecordPath, "", "application/json", "", "", http.StatusUnauthorized},
		{"wrong_auth", http.MethodGet, cloudflareRecordPath, "Bearer wrong", "application/json", "", "", http.StatusUnauthorized},
		{"unknown_zone", http.MethodGet, "/client/v4/zones/99999999999999999999999999999999/dns_records/" + cloudflareRecordID, auth, "application/json", "", "", http.StatusNotFound},
		{"unknown_record", http.MethodGet, "/client/v4/zones/" + cloudflareZoneID + "/dns_records/99999999999999999999999999999999", auth, "application/json", "", "", http.StatusNotFound},
		{"missing_accept", http.MethodGet, cloudflareRecordPath, auth, "", "", "", http.StatusBadRequest},
		{"unexpected_query", http.MethodGet, cloudflareRecordPath + "?foo=bar", auth, "application/json", "", "", http.StatusBadRequest},
		{"get_with_body", http.MethodGet, cloudflareRecordPath, auth, "application/json", "", "{}", http.StatusBadRequest},
		{"unexpected_post", http.MethodPost, cloudflareRecordPath, auth, "application/json", "", "", http.StatusMethodNotAllowed},
		{"unexpected_put", http.MethodPut, cloudflareRecordPath, auth, "application/json", "", "", http.StatusMethodNotAllowed},
		{"unexpected_delete", http.MethodDelete, cloudflareRecordPath, auth, "application/json", "", "", http.StatusMethodNotAllowed},
		{"missing_content_type", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "", `{"content":"203.0.113.20","ttl":300,"proxied":true}`, http.StatusBadRequest},
		{"invalid_json", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", "{", http.StatusBadRequest},
		{"unknown_field", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"203.0.113.20","ttl":300,"proxied":true,"extra":1}`, http.StatusBadRequest},
		{"trailing_json", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"203.0.113.20","ttl":300,"proxied":true}{}`, http.StatusBadRequest},
		{"empty_content", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"","ttl":300,"proxied":true}`, http.StatusBadRequest},
		{"missing_content", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"ttl":300,"proxied":true}`, http.StatusBadRequest},
		{"ttl_zero", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"203.0.113.20","ttl":0,"proxied":true}`, http.StatusBadRequest},
		{"ttl_two", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"203.0.113.20","ttl":2,"proxied":true}`, http.StatusBadRequest},
		{"ttl_59", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"203.0.113.20","ttl":59,"proxied":true}`, http.StatusBadRequest},
		{"ttl_86401", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"203.0.113.20","ttl":86401,"proxied":true}`, http.StatusBadRequest},
		{"missing_ttl", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"203.0.113.20","proxied":true}`, http.StatusBadRequest},
		{"missing_proxied", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"203.0.113.20","ttl":300}`, http.StatusBadRequest},
		{"get_record", http.MethodGet, cloudflareRecordPath, auth, "application/json", "", "", http.StatusOK},
		{"patch_auto_ttl", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"203.0.113.20","ttl":1,"proxied":true}`, http.StatusOK},
		{"patch_min_ttl", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"203.0.113.20","ttl":60,"proxied":false}`, http.StatusOK},
		{"patch_max_ttl", http.MethodPatch, cloudflareRecordPath, auth, "application/json", "application/json", `{"content":"203.0.113.20","ttl":86400,"proxied":true}`, http.StatusOK},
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
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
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
				t.Fatalf("got HTTP %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestCloudflareRollbackAndDrift(t *testing.T) {
	cases := []struct {
		name         string
		initTTL      int
		initProxied  bool
		newTTL       int
		newProxied   bool
		drift        bool
		driftContent string
		driftTTL     int
		driftProxied bool
	}{
		{
			name:        "successful_rollback",
			initTTL:     300,
			initProxied: false,
			newTTL:      600,
			newProxied:  true,
		},
		{
			name:        "successful_rollback_auto_ttl",
			initTTL:     1,
			initProxied: false,
			newTTL:      300,
			newProxied:  true,
		},
		{
			name:         "external_drift_content",
			initTTL:      300,
			initProxied:  false,
			newTTL:       600,
			newProxied:   true,
			drift:        true,
			driftContent: cloudflareOtherIP,
			driftTTL:     600,
			driftProxied: true,
		},
		{
			name:         "external_drift_ttl",
			initTTL:      300,
			initProxied:  false,
			newTTL:       600,
			newProxied:   true,
			drift:        true,
			driftContent: cloudflareNewIP,
			driftTTL:     1,
			driftProxied: true,
		},
		{
			name:         "external_drift_proxied",
			initTTL:      300,
			initProxied:  false,
			newTTL:       600,
			newProxied:   true,
			drift:        true,
			driftContent: cloudflareNewIP,
			driftTTL:     600,
			driftProxied: false,
		},
		{
			name:         "external_drift_new_timestamp_same_values",
			initTTL:      300,
			initProxied:  false,
			newTTL:       600,
			newProxied:   true,
			drift:        true,
			driftContent: cloudflareNewIP,
			driftTTL:     600,
			driftProxied: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, state := newStrictCloudflareMock(t, cloudflareOldIP, tc.initTTL, tc.initProxied)
			m, store, exec := newCloudflareTestRuntime(t, server.URL)

			ctx := context.Background()
			runID := "cloudflare-" + tc.name

			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:    runID,
				AgentID:  "verifier",
				ToolName: m.Metadata.Name,
				Input: map[string]any{
					"zone_id":   cloudflareZoneID,
					"record_id": cloudflareRecordID,
					"content":   cloudflareNewIP,
					"ttl":       tc.newTTL,
					"proxied":   tc.newProxied,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}

			content, ttl, proxied, calls := state.snapshot()
			if content != cloudflareNewIP || ttl != tc.newTTL || proxied != tc.newProxied {
				t.Fatalf("record was not updated: content=%s ttl=%d proxied=%v", content, ttl, proxied)
			}
			if !slices.Equal(calls, []string{http.MethodGet, http.MethodGet, http.MethodPatch}) {
				t.Fatalf("unexpected forward calls: %v", calls)
			}

			if tc.drift {
				state.externalUpdate(tc.driftContent, tc.driftTTL, tc.driftProxied)
			}

			rb, err := exec.RollbackRun(ctx, runID, "verifier", "test rollback")
			if err != nil {
				t.Fatal(err)
			}

			content, ttl, proxied, calls = state.snapshot()
			if tc.drift {
				if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount != 1 {
					t.Fatalf("expected drift failure and DLQ entry: %+v", rb)
				}
				if content != tc.driftContent || ttl != tc.driftTTL || proxied != tc.driftProxied ||
					!slices.Equal(calls, []string{http.MethodGet, http.MethodGet, http.MethodPatch, http.MethodGet}) {
					t.Fatalf("unsafe rollback: content=%s ttl=%d proxied=%v calls=%v", content, ttl, proxied, calls)
				}
			} else {
				if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
					t.Fatalf("rollback failed: %+v", rb)
				}
				if content != cloudflareOldIP || ttl != tc.initTTL || proxied != tc.initProxied ||
					!slices.Equal(calls, []string{http.MethodGet, http.MethodGet, http.MethodPatch, http.MethodGet, http.MethodPatch}) {
					t.Fatalf("unexpected rollback: content=%s ttl=%d proxied=%v calls=%v", content, ttl, proxied, calls)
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
				if strings.Contains(string(ev.PayloadJSON), cloudflareTestToken) {
					t.Fatal("credential leaked into audit records")
				}
			}
		})
	}
}

func TestCloudflareMalformedPreflight(t *testing.T) {
	baseResult := func(overrides map[string]any, omit ...string) string {
		res := map[string]any{
			"id":          cloudflareRecordID,
			"content":     cloudflareOldIP,
			"ttl":         300,
			"proxied":     false,
			"modified_on": "2027-01-01T12:00:00.000000Z",
		}
		for _, k := range omit {
			delete(res, k)
		}
		for k, v := range overrides {
			res[k] = v
		}
		b, err := json.Marshal(map[string]any{"success": true, "result": res})
		if err != nil {
			panic(fmt.Sprintf("marshal malformed preflight: %v", err))
		}
		return string(b)
	}

	cases := []struct {
		name string
		body string
	}{
		{"missing_content", baseResult(nil, "content")},
		{"null_content", baseResult(map[string]any{"content": nil})},
		{"empty_content", baseResult(map[string]any{"content": ""})},
		{"numeric_content", baseResult(map[string]any{"content": 42})},
		{"boolean_content", baseResult(map[string]any{"content": false})},
		{"object_content", baseResult(map[string]any{"content": map[string]any{}})},
		{"missing_modified_on", baseResult(nil, "modified_on")},
		{"null_modified_on", baseResult(map[string]any{"modified_on": nil})},
		{"empty_modified_on", baseResult(map[string]any{"modified_on": ""})},
		{"numeric_modified_on", baseResult(map[string]any{"modified_on": 123})},
		{"missing_ttl", baseResult(nil, "ttl")},
		{"null_ttl", baseResult(map[string]any{"ttl": nil})},
		{"empty_ttl", baseResult(map[string]any{"ttl": ""})},
		{"boolean_ttl", baseResult(map[string]any{"ttl": false})},
		{"object_ttl", baseResult(map[string]any{"ttl": map[string]any{}})},
		{"missing_proxied", baseResult(nil, "proxied")},
		{"null_proxied", baseResult(map[string]any{"proxied": nil})},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			patchCalls := 0

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.Method {
				case http.MethodGet:
					_, _ = io.WriteString(w, tc.body)
				case http.MethodPatch:
					mu.Lock()
					patchCalls++
					mu.Unlock()
					_ = json.NewEncoder(w).Encode(map[string]any{
						"success": true,
						"result": map[string]any{
							"id":          cloudflareRecordID,
							"content":     cloudflareNewIP,
							"ttl":         600,
							"proxied":     true,
							"modified_on": "2027-01-01T12:00:01.000000Z",
						},
					})
				default:
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			t.Cleanup(server.Close)

			m, _, exec := newCloudflareTestRuntime(t, server.URL)

			res, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
				RunID:    "cf-malformed-" + tc.name,
				AgentID:  "verifier",
				ToolName: m.Metadata.Name,
				Input: map[string]any{
					"zone_id":   cloudflareZoneID,
					"record_id": cloudflareRecordID,
					"content":   cloudflareNewIP,
					"ttl":       600,
					"proxied":   true,
				},
			})

			mu.Lock()
			count := patchCalls
			mu.Unlock()

			if count != 0 {
				t.Fatalf("unsafe forward operation: %d PATCH calls", count)
			}
			if err == nil && res != nil && res.State == saga.StateCommitted {
				t.Fatal("invalid preflight resulted in committed step")
			}
		})
	}
}

func TestCloudflareCompensateRejectsNullProxied(t *testing.T) {
	var mu sync.Mutex
	patchCalls := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": map[string]any{
					"id":          cloudflareRecordID,
					"content":     cloudflareNewIP,
					"ttl":         600,
					"proxied":     true,
					"modified_on": "2027-01-01T12:00:01.000000Z",
				},
			})
		case http.MethodPatch:
			mu.Lock()
			patchCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": map[string]any{
					"id":          cloudflareRecordID,
					"content":     cloudflareOldIP,
					"ttl":         300,
					"proxied":     nil,
					"modified_on": "2027-01-01T12:00:02.000000Z",
				},
			})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(server.Close)

	m := cloneManifestWithTarget(loadCloudflareManifest(t), server.URL)
	drv := runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true})

	_, err := drv.ExecuteCompensate(context.Background(), runner.ExecRequest{
		Manifest:  m,
		Operation: m.Spec.Compensate,
		Context: runner.TemplateContext{
			Input: map[string]any{
				"zone_id":   cloudflareZoneID,
				"record_id": cloudflareRecordID,
				"content":   cloudflareNewIP,
				"ttl":       600,
				"proxied":   true,
			},
			Preflight: map[string]any{
				"record_id":     cloudflareRecordID,
				"prior_content": cloudflareOldIP,
				"prior_ttl":     300,
				"prior_proxied": nil,
				"modified_on":   "2027-01-01T12:00:00.000000Z",
			},
			Forward: map[string]any{
				"record_id":   cloudflareRecordID,
				"content":     cloudflareNewIP,
				"ttl":         600,
				"proxied":     true,
				"modified_on": "2027-01-01T12:00:01.000000Z",
			},
			Secret: runner.SecretData{Value: cloudflareTestToken},
		},
	})

	mu.Lock()
	count := patchCalls
	mu.Unlock()

	if count != 0 {
		t.Fatalf("unsafe compensate operation: %d PATCH calls", count)
	}
	if !errors.Is(err, runner.ErrGuardViolation) {
		t.Fatalf("expected ErrGuardViolation, got %v", err)
	}
}
