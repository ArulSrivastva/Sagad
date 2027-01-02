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
	vercelTestToken = "mock-vercel-bearer-token" //nolint:gosec // Test fixture.
	vercelProjectID = "prj_1234567890abcdef"
	vercelEnvID     = "env_existing_001"
	vercelNewEnvID  = "env_created_002"
	vercelOldValue  = "old-secret-db-dsn-value"
	vercelNewValue  = "new-secret-db-dsn-value"
)

type vercelEnvRecord struct {
	ID        string   `json:"id"`
	Key       string   `json:"key"`
	Value     any      `json:"value,omitempty"`
	Target    []string `json:"target"`
	Type      string   `json:"type"`
	UpdatedAt int64    `json:"updatedAt"`
}

type vercelMockState struct {
	mu    sync.Mutex
	envs  map[string]*vercelEnvRecord
	seq   int64
	calls []string
}

func newVercelState(seedExisting bool) *vercelMockState {
	envs := make(map[string]*vercelEnvRecord)
	if seedExisting {
		envs[vercelEnvID] = &vercelEnvRecord{
			ID:        vercelEnvID,
			Key:       "DATABASE_URL",
			Value:     vercelOldValue,
			Target:    []string{"production"},
			Type:      "encrypted",
			UpdatedAt: 1700000000000,
		}
	}
	return &vercelMockState{envs: envs, seq: 1700000000000}
}

func (s *vercelMockState) snapshotCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func (s *vercelMockState) envExists(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.envs[id]
	return ok
}

//nolint:unparam // ok flag mirrors map lookup convention for callers
func (s *vercelMockState) getEnv(id string) (vercelEnvRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.envs[id]
	if !ok {
		return vercelEnvRecord{}, false
	}
	cp := *rec
	cp.Target = slices.Clone(rec.Target)
	return cp, true
}

func (s *vercelMockState) externalDelete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.envs, id)
}

func (s *vercelMockState) externalMutate(id, val string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.envs[id]; ok {
		rec.Value = val
		s.seq += 100
		rec.UpdatedAt = s.seq
	}
}

func newStrictVercelMock(t *testing.T, seedExisting bool) (*httptest.Server, *vercelMockState) {
	t.Helper()
	state := newVercelState(seedExisting)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()

		state.calls = append(state.calls, r.Method+" "+r.URL.Path)

		if r.Header.Get("Authorization") != "Bearer "+vercelTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		listPath := "/v9/projects/" + vercelProjectID + "/env"
		createPath := "/v10/projects/" + vercelProjectID + "/env"
		itemPrefix := listPath + "/"

		switch {
		case r.Method == http.MethodGet && r.URL.Path == listPath:
			if r.Header.Get("Accept") != "application/json" || r.URL.RawQuery != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			envs := make([]vercelEnvRecord, 0, len(state.envs))
			for _, rec := range state.envs {
				envs = append(envs, *rec)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"envs": envs})

		case r.Method == http.MethodPost && r.URL.Path == createPath:
			if r.Header.Get("Content-Type") != "application/json" ||
				r.Header.Get("Accept") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var body struct {
				Key    string   `json:"key"`
				Value  string   `json:"value"`
				Target []string `json:"target"`
				Type   string   `json:"type"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if err := dec.Decode(new(any)); err != io.EOF {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if body.Key == "" || body.Value == "" || len(body.Target) == 0 || body.Type == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			state.seq++
			rec := &vercelEnvRecord{
				ID:        vercelNewEnvID,
				Key:       body.Key,
				Value:     body.Value,
				Target:    slices.Clone(body.Target),
				Type:      body.Type,
				UpdatedAt: state.seq,
			}
			state.envs[rec.ID] = rec
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"created": rec})

		case strings.HasPrefix(r.URL.Path, itemPrefix):
			envID := strings.TrimPrefix(r.URL.Path, itemPrefix)
			rec, ok := state.envs[envID]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			switch r.Method {
			case http.MethodGet:
				if r.Header.Get("Accept") != "application/json" || r.URL.RawQuery != "" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(rec)

			case http.MethodPatch:
				if r.Header.Get("Content-Type") != "application/json" ||
					r.Header.Get("Accept") != "application/json" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				var body struct {
					Value  string   `json:"value"`
					Target []string `json:"target"`
					Type   string   `json:"type"`
				}
				dec := json.NewDecoder(r.Body)
				dec.DisallowUnknownFields()
				if err := dec.Decode(&body); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if err := dec.Decode(new(any)); err != io.EOF {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if body.Value == "" || len(body.Target) == 0 || body.Type == "" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				state.seq++
				rec.Value = body.Value
				rec.Target = slices.Clone(body.Target)
				rec.Type = body.Type
				rec.UpdatedAt = state.seq
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(rec)

			case http.MethodDelete:
				if r.Header.Get("Accept") != "application/json" || r.URL.RawQuery != "" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				delete(state.envs, envID)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"id": envID})

			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	t.Cleanup(srv.Close)
	return srv, state
}

func newVercelRuntime(t *testing.T, manifestFile, targetURL string) (
	*ocs.Manifest, *ledger.SQLiteStore, *gateway.Executor,
) {
	t.Helper()

	ctx := context.Background()
	path := filepath.Join("..", "..", "..", "compensators", "vercel", manifestFile)
	m, errs := ocs.ValidateFile(path)
	if len(errs) > 0 {
		t.Fatalf("manifest %s validation failed: %v", manifestFile, errs)
	}
	if m.Spec.DriftCheck == nil || m.Spec.DriftCheck.Mode != "strict_cas" {
		t.Fatalf("manifest %s must enforce strict_cas driftCheck: %+v", manifestFile, m.Spec.DriftCheck)
	}
	if m.Spec.Forward == nil || m.Spec.Forward.TimeoutMs <= 0 ||
		m.Spec.Preflight == nil || m.Spec.Preflight.TimeoutMs <= 0 ||
		m.Spec.Compensate == nil || m.Spec.Compensate.TimeoutMs <= 0 {
		t.Fatalf("manifest %s must specify positive timeoutMs on preflight/forward/compensate", manifestFile)
	}
	if m.Spec.Audit == nil ||
		!slices.Contains(m.Spec.Audit.RedactFields, "$.headers.Authorization") ||
		!slices.Contains(m.Spec.Audit.RedactFields, "$.input.value") {
		t.Fatalf("manifest %s must redact Authorization and env value: %+v", manifestFile, m.Spec.Audit)
	}

	m = cloneManifestWithTarget(m, targetURL)

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "vercel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}

	r := runner.NewRunner(runner.MapSecretProvider{
		Values: map[string]string{m.Spec.CredentialRef: vercelTestToken},
	})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(
		runner.HTTPDriverConfig{AllowPrivateNetwork: true},
	))

	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("v", 32)))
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
			ID:     "vercel-env-var",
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

func assertNoVercelSecretsLeaked(t *testing.T, store *ledger.SQLiteStore, runID string, forbiddenSecrets ...string) {
	t.Helper()
	var events []*ledger.AuditEvent
	if err := store.WithTx(context.Background(), func(tx ledger.Tx) error {
		var txErr error
		events, txErr = tx.ListAuditEvents(context.Background(), runID)
		return txErr
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("expected audit events")
	}
	for _, ev := range events {
		payload := string(ev.PayloadJSON)
		for _, secret := range forbiddenSecrets {
			if strings.Contains(payload, secret) {
				t.Fatalf("secret leaked into audit event %d: %s", ev.Seq, payload)
			}
		}
	}
}

func TestVercelWireContract(t *testing.T) {
	srv, _ := newStrictVercelMock(t, true)
	auth := "Bearer " + vercelTestToken
	listPath := "/v9/projects/" + vercelProjectID + "/env"
	createPath := "/v10/projects/" + vercelProjectID + "/env"
	itemPath := listPath + "/" + vercelEnvID

	cases := []struct {
		name, method, path, auth, accept, contentType, body string
		want                                                int
	}{
		{"missing_auth", "GET", listPath, "", "application/json", "", "", 401},
		{"wrong_auth", "GET", listPath, "Bearer wrong", "application/json", "", "", 401},
		{"unknown_project", "GET", "/v9/projects/other/env", auth, "application/json", "", "", 404},
		{"missing_accept_list", "GET", listPath, auth, "", "", "", 400},
		{"unknown_env_item", "GET", listPath + "/missing", auth, "application/json", "", "", 404},
		{"invalid_json_create", "POST", createPath, auth, "application/json", "application/json", "{", 400},
		{"unknown_field_create", "POST", createPath, auth, "application/json", "application/json",
			`{"key":"API_KEY","value":"v","target":["production"],"type":"plain","extra":1}`, 400},
		{"list_envs", "GET", listPath, auth, "application/json", "", "", 200},
		{"create_env", "POST", createPath, auth, "application/json", "application/json",
			`{"key":"API_KEY","value":"secret-val","target":["production"],"type":"encrypted"}`, 201},
		{"patch_env", "PATCH", itemPath, auth, "application/json", "application/json",
			`{"value":"updated-val","target":["production","preview"],"type":"encrypted"}`, 200},
		{"delete_created_env", "DELETE", listPath + "/" + vercelNewEnvID, auth, "application/json", "", "", 200},
		{"method_not_allowed", "PUT", itemPath, auth, "application/json", "", "", 405},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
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
			resp, err := srv.Client().Do(req)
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

func TestVercelCreateEnvRollbackAndDrift(t *testing.T) {
	for _, drift := range []bool{false, true} {
		name := "successful_rollback"
		if drift {
			name = "external_drift_deleted"
		}
		t.Run(name, func(t *testing.T) {
			srv, state := newStrictVercelMock(t, false)
			m, store, exec := newVercelRuntime(t, "env_var_create.yaml", srv.URL)

			ctx := context.Background()
			runID := "vercel-create-" + name
			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:    runID,
				AgentID:  "verifier",
				ToolName: m.Metadata.Name,
				Input: map[string]any{
					"project_id": vercelProjectID,
					"key":        "STRIPE_SECRET",
					"value":      vercelNewValue,
					"target":     []any{"production", "preview"},
					"type":       "encrypted",
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}
			if !state.envExists(vercelNewEnvID) {
				t.Fatal("expected created env var to exist after forward")
			}

			if drift {
				state.externalDelete(vercelNewEnvID)
			}

			rb, err := exec.RollbackRun(ctx, runID, "verifier", "test vercel create rollback")
			if err != nil {
				t.Fatal(err)
			}
			if drift {
				if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount != 1 {
					t.Fatalf("expected drift failure and DLQ entry: %+v", rb)
				}
			} else {
				if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
					t.Fatalf("rollback failed: %+v", rb)
				}
				if state.envExists(vercelNewEnvID) {
					t.Fatal("created env var should be deleted on rollback")
				}
				wantCalls := []string{
					"GET /v9/projects/" + vercelProjectID + "/env",
					"POST /v10/projects/" + vercelProjectID + "/env",
					"GET /v9/projects/" + vercelProjectID + "/env",
					"DELETE /v9/projects/" + vercelProjectID + "/env/" + vercelNewEnvID,
				}
				if calls := state.snapshotCalls(); !slices.Equal(calls, wantCalls) {
					t.Fatalf("unexpected call trace: got %v, want %v", calls, wantCalls)
				}
			}
			assertNoVercelSecretsLeaked(t, store, runID, vercelTestToken)
		})
	}
}

func TestVercelUpdateEnvRollbackAndDrift(t *testing.T) {
	for _, drift := range []bool{false, true} {
		name := "successful_rollback"
		if drift {
			name = "external_drift_modified"
		}
		t.Run(name, func(t *testing.T) {
			srv, state := newStrictVercelMock(t, true)
			m, store, exec := newVercelRuntime(t, "env_var_update.yaml", srv.URL)

			ctx := context.Background()
			runID := "vercel-update-" + name
			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:    runID,
				AgentID:  "verifier",
				ToolName: m.Metadata.Name,
				Input: map[string]any{
					"project_id": vercelProjectID,
					"env_id":     vercelEnvID,
					"value":      vercelNewValue,
					"target":     []any{"production", "preview"},
					"type":       "sensitive",
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}
			rec, _ := state.getEnv(vercelEnvID)
			if rec.Value != vercelNewValue || rec.Type != "sensitive" {
				t.Fatalf("unexpected env state after forward: %+v", rec)
			}

			const externalOverride = "external-override-value"
			if drift {
				state.externalMutate(vercelEnvID, externalOverride)
			}

			rb, err := exec.RollbackRun(ctx, runID, "verifier", "test vercel update rollback")
			if err != nil {
				t.Fatal(err)
			}
			rec, _ = state.getEnv(vercelEnvID)
			if drift {
				if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount != 1 {
					t.Fatalf("expected drift failure and DLQ entry: %+v", rb)
				}
				if rec.Value != externalOverride {
					t.Fatalf("unsafe rollback overwrote external mutation: %+v", rec)
				}
			} else {
				if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
					t.Fatalf("rollback failed: %+v", rb)
				}
				if rec.Value != vercelOldValue || rec.Type != "encrypted" || !slices.Equal(rec.Target, []string{"production"}) {
					t.Fatalf("rollback did not restore original env config: %+v", rec)
				}
			}
			assertNoVercelSecretsLeaked(t, store, runID, vercelTestToken, vercelOldValue, vercelNewValue)
		})
	}
}

func TestVercelUpdateRefusesUnrestorablePreflight(t *testing.T) {
	for name, missingVal := range map[string]any{
		"nil_value":   nil,
		"empty_value": "",
		"bool_value":  false,
	} {
		t.Run(name, func(t *testing.T) {
			srv, state := newStrictVercelMock(t, true)
			state.mu.Lock()
			state.envs[vercelEnvID].Value = missingVal
			state.mu.Unlock()

			m, _, exec := newVercelRuntime(t, "env_var_update.yaml", srv.URL)
			res, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
				RunID:    "vercel-unrestorable-" + name,
				AgentID:  "verifier",
				ToolName: m.Metadata.Name,
				Input: map[string]any{
					"project_id": vercelProjectID,
					"env_id":     vercelEnvID,
					"value":      vercelNewValue,
					"target":     []any{"production"},
					"type":       "encrypted",
				},
			})
			if err == nil && res != nil && res.State == saga.StateCommitted {
				t.Fatalf("expected refusal on unrestorable prior_value, got COMMITTED")
			}
			for _, c := range state.snapshotCalls() {
				if strings.HasPrefix(c, "PATCH ") {
					t.Fatalf("unsafe PATCH dispatched despite unrestorable prior_value: %s", c)
				}
			}
		})
	}
}
