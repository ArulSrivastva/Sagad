package verify

import (
	"context"
	"encoding/json"
	"errors"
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
	confluenceCloudID = "11111111-2222-3333-4444-555555555555"
	confluencePageID  = "123456"
	confluenceToken   = "mock-confluence-token" //nolint:gosec // mock fixture only.
	confluenceOld     = "Original \"page\""
	confluenceNew     = "Renamed \"page\"\n第二页"
	confluencePath    = "/ex/confluence/" + confluenceCloudID + "/wiki/api/v2/pages/" + confluencePageID
)

type confluenceState struct {
	mu     sync.Mutex
	title  string
	status string
	calls  []string
}

func (s *confluenceState) snapshot() (string, string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.title, s.status, slices.Clone(s.calls)
}

func (s *confluenceState) edit(title, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.title, s.status = title, status
}

// The mock models only the documented GET page and PUT page-title endpoints.
// Each rejects unexpected methods, paths, headers, query parameters, and bodies.
func newStrictConfluenceMock(t *testing.T) (*httptest.Server, *confluenceState) {
	t.Helper()
	st := &confluenceState{title: confluenceOld, status: "current"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+confluenceToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Accept") != "application/json" {
			http.Error(w, "expected JSON accept header", http.StatusBadRequest)
			return
		}
		if r.URL.Path != confluencePath && r.URL.Path != confluencePath+"/title" {
			http.Error(w, "unknown endpoint or page", http.StatusNotFound)
			return
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		st.calls = append(st.calls, r.Method)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == confluencePath:
			raw, err := io.ReadAll(r.Body)
			if err != nil || len(raw) != 0 || r.URL.RawQuery != "status=current" {
				http.Error(w, "invalid GET", http.StatusBadRequest)
				return
			}
			if st.status != "current" {
				http.Error(w, "current page not found", http.StatusNotFound)
				return
			}
		case r.Method == http.MethodPut && r.URL.Path == confluencePath+"/title":
			if r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
				http.Error(w, "invalid PUT headers or query", http.StatusBadRequest)
				return
			}
			var payload struct {
				Status string `json:"status"`
				Title  string `json:"title"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&payload); err != nil || payload.Status != "current" ||
				strings.TrimSpace(payload.Title) == "" || dec.Decode(new(any)) != io.EOF {
				http.Error(w, "expected current status and title only", http.StatusBadRequest)
				return
			}
			if st.status != "current" {
				http.Error(w, "page status conflict", http.StatusConflict)
				return
			}
			st.title = payload.Title
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": confluencePageID, "status": st.status, "title": st.title,
		})
	}))
	t.Cleanup(server.Close)
	return server, st
}

func confluenceManifestPath() string {
	return filepath.Join("..", "..", "..", "compensators", "confluence", "page_update_title.yaml")
}

func confluenceTestManifest(t *testing.T) *ocs.Manifest {
	t.Helper()
	m, errs := ocs.ValidateFile(confluenceManifestPath())
	if len(errs) != 0 {
		t.Fatalf("validate Confluence manifest: %v", errs)
	}
	return m
}

func TestConfluenceManifestValidates(t *testing.T) {
	m := confluenceTestManifest(t)
	if m.Metadata.Name != "confluence.pages.update_title" ||
		m.Spec.Driver != ocs.DriverHTTP || m.Spec.Reversibility != ocs.ReversibilityReversible ||
		m.Spec.CredentialRef != "secret://confluence/oauth_token" {
		t.Fatalf("unexpected manifest metadata or connector: %+v", m)
	}
	for _, tc := range []struct {
		op     *ocs.Operation
		method string
	}{
		{m.Spec.Preflight, http.MethodGet},
		{m.Spec.Forward, http.MethodPut},
		{m.Spec.Compensate, http.MethodPut},
	} {
		if tc.op == nil || tc.op.Method != tc.method || tc.op.TimeoutMs <= 0 ||
			tc.op.Headers["Authorization"] != "Bearer {{ .secret.value }}" ||
			!strings.HasPrefix(tc.op.URL, "https://api.atlassian.com/ex/confluence/") {
			t.Fatalf("unexpected operation: %+v", tc.op)
		}
	}
	if m.Spec.DriftCheck == nil || m.Spec.DriftCheck.Mode != "strict_cas" ||
		m.Spec.DriftCheck.Expression != "current.title == forward.title" {
		t.Fatal("expected strict CAS on title")
	}
	if m.Spec.Audit == nil || !slices.Contains(m.Spec.Audit.RedactFields, "$.headers.Authorization") {
		t.Fatal("missing Authorization audit redaction")
	}
}

func TestConfluenceStrictWireShape(t *testing.T) {
	server, _ := newStrictConfluenceMock(t)
	get := confluencePath + "?status=current"
	put := confluencePath + "/title"
	goodBody := `{"status":"current","title":"new title"}`
	auth := "Bearer " + confluenceToken
	for _, tc := range []struct {
		name, method, path, auth, accept, contentType, body string
		want                                                int
	}{
		{"missing_auth", "GET", get, "", "application/json", "", "", 401},
		{"wrong_auth", "GET", get, "Bearer wrong", "application/json", "", "", 401},
		{"missing_accept", "GET", get, auth, "", "", "", 400},
		{"wrong_path", "GET", "/wiki/api/v2/pages/123456", auth, "application/json", "", "", 404},
		{"wrong_page", "GET", strings.Replace(get, confluencePageID, "999", 1), auth, "application/json", "", "", 404},
		{"missing_query", "GET", confluencePath, auth, "application/json", "", "", 400},
		{"extra_query", "GET", get + "&extra=1", auth, "application/json", "", "", 400},
		{"get_body", "GET", get, auth, "application/json", "", "{}", 400},
		{"post_not_put", "POST", put, auth, "application/json", "application/json", goodBody, 405},
		{"put_wrong_path", "PUT", confluencePath, auth, "application/json", "application/json", goodBody, 405},
		{"put_query", "PUT", put + "?extra=1", auth, "application/json", "application/json", goodBody, 400},
		{"missing_content_type", "PUT", put, auth, "application/json", "", goodBody, 400},
		{"extra_field", "PUT", put, auth, "application/json", "application/json", `{"status":"current","title":"new","body":{}}`, 400},
		{"missing_title", "PUT", put, auth, "application/json", "application/json", `{"status":"current"}`, 400},
		{"wrong_status", "PUT", put, auth, "application/json", "application/json", `{"status":"archived","title":"new"}`, 400},
		{"trailing_json", "PUT", put, auth, "application/json", "application/json", goodBody + "{}", 400},
		{"get", "GET", get, auth, "application/json", "", "", 200},
		{"rename", "PUT", put, auth, "application/json", "application/json", goodBody, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), tc.method, server.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", tc.auth)
			req.Header.Set("Accept", tc.accept)
			req.Header.Set("Content-Type", tc.contentType)
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("HTTP status %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func newConfluenceRuntime(t *testing.T, target string) (*ocs.Manifest, *ledger.SQLiteStore, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	m := cloneManifestWithTarget(confluenceTestManifest(t), target)
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "confluence.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{m.Spec.CredentialRef: confluenceToken}})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("c", 32)))
	if err != nil {
		t.Fatal(err)
	}
	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{m.Metadata.Name: m}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion: "policy.sagad.io/v1alpha1", Version: "verify", DefaultAction: "deny",
		Rules: []policy.Rule{{ID: "confluence-title", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatal(err)
	}
	return m, store, gateway.NewExecutor(store, coord, pe, r, gate.NewService(gate.Config{}, store, coord), manifests)
}

func TestConfluenceRollbackAndDrift(t *testing.T) {
	for _, tc := range []struct {
		name, driftTitle, driftStatus string
	}{
		{name: "roundtrip"},
		{name: "title_drift", driftTitle: "Human edit", driftStatus: "current"},
		{name: "archived_drift", driftTitle: confluenceNew, driftStatus: "archived"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, st := newStrictConfluenceMock(t)
			m, store, exec := newConfluenceRuntime(t, server.URL)
			ctx := context.Background()
			runID := "confluence-" + tc.name
			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID: runID, AgentID: "verifier", ToolName: m.Metadata.Name,
				Input: map[string]any{"cloud_id": confluenceCloudID, "page_id": confluencePageID, "title": confluenceNew},
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}
			title, status, calls := st.snapshot()
			if title != confluenceNew || status != "current" || !slices.Equal(calls, []string{"GET", "PUT"}) {
				t.Fatalf("unexpected forward state: %q %q %v", title, status, calls)
			}
			if tc.driftTitle != "" {
				st.edit(tc.driftTitle, tc.driftStatus)
			}
			rb, err := exec.RollbackRun(ctx, runID, "verifier", "test rollback")
			if err != nil {
				t.Fatal(err)
			}
			title, status, calls = st.snapshot()
			if tc.driftTitle == "" {
				if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 ||
					title != confluenceOld || status != "current" || !slices.Equal(calls, []string{"GET", "PUT", "GET", "PUT"}) {
					t.Fatalf("rollback failed: %+v, state %q %q, calls %v", rb, title, status, calls)
				}
			} else if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount != 1 ||
				title != tc.driftTitle || status != tc.driftStatus || !slices.Equal(calls, []string{"GET", "PUT", "GET"}) {
				t.Fatalf("unsafe rollback: %+v, state %q %q, calls %v", rb, title, status, calls)
			}
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				events, err := tx.ListAuditEvents(ctx, runID)
				if err != nil {
					return err
				}
				if len(events) == 0 {
					t.Error("expected audit events")
				}
				for _, ev := range events {
					if strings.Contains(string(ev.PayloadJSON), confluenceToken) {
						t.Error("audit leaked mock token")
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestConfluenceInvalidInputDoesNotCallAPI(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		value     any
	}{
		{"path_injection", "page_id", "../other"},
		{"cloud_id_injection", "cloud_id", "evil.example/"},
		{"empty_title", "title", ""},
		{"blank_title", "title", "  "},
		{"unknown_property", "status", "archived"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, st := newStrictConfluenceMock(t)
			m, _, exec := newConfluenceRuntime(t, server.URL)
			input := map[string]any{"cloud_id": confluenceCloudID, "page_id": confluencePageID, "title": confluenceNew}
			input[tc.key] = tc.value
			_, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
				RunID: "confluence-invalid", AgentID: "verifier", ToolName: m.Metadata.Name, Input: input,
			})
			if !errors.Is(err, gateway.ErrPolicyDenied) {
				t.Fatalf("expected policy denial, got %v", err)
			}
			title, _, calls := st.snapshot()
			if title != confluenceOld || len(calls) != 0 {
				t.Fatalf("invalid input reached API: %q %v", title, calls)
			}
		})
	}
}
