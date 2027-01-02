package verify

import (
	"context"
	"encoding/json"
	"fmt"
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
	testNotionAPIToken = "secret_notion_test_token_123" //nolint:gosec // G101: mock test fixture value.
	testNotionPageID   = "11111111-2222-3333-4444-555555555555"
	testNotionVersion  = "2022-06-28"
)

type recordedNotionReq struct {
	Method  string
	Path    string
	Auth    string
	Version string
}

type notionMockState struct {
	mu             sync.Mutex
	archived       bool
	editSeq        int
	lastEditedTime string
	requests       []recordedNotionReq
}

func (s *notionMockState) snapshot() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.archived, s.lastEditedTime
}

func (s *notionMockState) setExternalState(archived bool, lastEditedTime string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.archived = archived
	s.lastEditedTime = lastEditedTime
}

func (s *notionMockState) countMethod(method string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, req := range s.requests {
		if req.Method == method {
			n++
		}
	}
	return n
}

func isValidNotionPageID(id string) bool {
	if len(id) != 32 && len(id) != 36 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex && c != '-' {
			return false
		}
	}
	return true
}

//nolint:unparam // helper takes initialArchived for clarity at call sites
func newStrictNotionMock(t *testing.T, initialArchived, lyingUndo bool) (*httptest.Server, *notionMockState) {
	t.Helper()
	st := &notionMockState{
		archived:       initialArchived,
		lastEditedTime: "2026-12-30T10:00:00.000Z",
	}
	const pagesPrefix = "/v1/pages/"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		notionVer := r.Header.Get("Notion-Version")
		st.mu.Lock()
		st.requests = append(st.requests, recordedNotionReq{
			Method:  r.Method,
			Path:    r.URL.Path,
			Auth:    auth,
			Version: notionVer,
		})
		st.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if auth != "Bearer "+testNotionAPIToken {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object":  "error",
				"status":  401,
				"code":    "unauthorized",
				"message": "API token is invalid.",
			})
			return
		}
		if notionVer != testNotionVersion {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object":  "error",
				"status":  400,
				"code":    "validation_error",
				"message": "Notion-Version header is missing or invalid.",
			})
			return
		}
		if len(r.URL.Query()) > 0 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object":  "error",
				"status":  400,
				"code":    "validation_error",
				"message": "Unexpected query parameters.",
			})
			return
		}
		if !strings.HasPrefix(r.URL.Path, pagesPrefix) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object":  "error",
				"status":  404,
				"code":    "object_not_found",
				"message": "Could not find endpoint.",
			})
			return
		}

		pageID := strings.TrimPrefix(r.URL.Path, pagesPrefix)
		if pageID == "" || strings.Contains(pageID, "/") {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object":  "error",
				"status":  404,
				"code":    "object_not_found",
				"message": "Could not find page.",
			})
			return
		}
		if !isValidNotionPageID(pageID) || pageID != testNotionPageID {
			if !isValidNotionPageID(pageID) {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"object":  "error",
					"status":  400,
					"code":    "validation_error",
					"message": "path failed validation: path.page_id should be a valid uuid.",
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object":  "error",
				"status":  404,
				"code":    "object_not_found",
				"message": "Could not find page.",
			})
			return
		}

		switch r.Method {
		case http.MethodGet:
			arch, edited := st.snapshot()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object":           "page",
				"id":               pageID,
				"archived":         arch,
				"last_edited_time": edited,
			})
		case http.MethodPatch:
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"object":  "error",
					"status":  400,
					"code":    "validation_error",
					"message": "Content-Type must be application/json.",
				})
				return
			}
			var payload struct {
				Archived *bool `json:"archived"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&payload); err != nil || payload.Archived == nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"object":  "error",
					"status":  400,
					"code":    "validation_error",
					"message": "Body must contain boolean archived field.",
				})
				return
			}
			st.mu.Lock()
			if !lyingUndo || *payload.Archived {
				st.archived = *payload.Archived
				st.editSeq++
				st.lastEditedTime = fmt.Sprintf("2026-12-30T10:01:%02d.000Z", st.editSeq)
			}
			arch := st.archived
			edited := st.lastEditedTime
			st.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object":           "page",
				"id":               pageID,
				"archived":         arch,
				"last_edited_time": edited,
			})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object":  "error",
				"status":  405,
				"code":    "method_not_allowed",
				"message": "Method not allowed.",
			})
		}
	}))
	return srv, st
}

func notionManifestPath() string {
	return filepath.Join("..", "..", "..", "compensators", "notion", "page_archive.yaml")
}

func newNotionTestRuntime(t *testing.T, targetURL, apiToken string) (*ocs.Manifest, *ledger.SQLiteStore, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	m, errs := ocs.ValidateFile(notionManifestPath())
	if len(errs) > 0 {
		t.Fatalf("notion manifest validation failed: %v", errs)
	}
	targetManifest := cloneManifestWithTarget(m, targetURL)

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "notion_verify.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}

	r := runner.NewRunner(runner.MapSecretProvider{
		Values: map[string]string{targetManifest.Spec.CredentialRef: apiToken},
	})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))

	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("n", 32)))
	if err != nil {
		t.Fatalf("NewChainRecorder: %v", err)
	}
	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{targetManifest.Metadata.Name: targetManifest}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "notion-page-archive", Tool: targetManifest.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)
	return targetManifest, store, exec
}

func TestNotionManifestValidates(t *testing.T) {
	m, errs := ocs.ValidateFile(notionManifestPath())
	if len(errs) > 0 {
		t.Fatalf("expected valid notion manifest, got errors: %v", errs)
	}
	if m.Metadata.Name != "notion.pages.archive" {
		t.Fatalf("expected tool name notion.pages.archive, got %q", m.Metadata.Name)
	}
	if m.Spec.Driver != ocs.DriverHTTP {
		t.Fatalf("expected driver http, got %q", m.Spec.Driver)
	}
	if m.Spec.Reversibility != ocs.ReversibilityReversible {
		t.Fatalf("expected reversibility reversible, got %q", m.Spec.Reversibility)
	}
	if m.Spec.CredentialRef != "secret://notion/api_token" {
		t.Fatalf("unexpected credentialRef: %q", m.Spec.CredentialRef)
	}
	envName, err := runner.SecretRefToEnvVar(m.Spec.CredentialRef)
	if err != nil || envName != "SAGAD_SECRET_NOTION_API_TOKEN" {
		t.Fatalf("expected SAGAD_SECRET_NOTION_API_TOKEN, got %q err=%v", envName, err)
	}
	if m.Spec.Preflight == nil || m.Spec.Preflight.Method != http.MethodGet || m.Spec.Preflight.TimeoutMs <= 0 {
		t.Fatalf("preflight must use GET with positive timeoutMs: %+v", m.Spec.Preflight)
	}
	if m.Spec.Forward == nil || m.Spec.Forward.Method != http.MethodPatch || m.Spec.Forward.TimeoutMs <= 0 {
		t.Fatalf("forward must use PATCH with positive timeoutMs: %+v", m.Spec.Forward)
	}
	if m.Spec.Compensate == nil || m.Spec.Compensate.Method != http.MethodPatch || m.Spec.Compensate.TimeoutMs <= 0 {
		t.Fatalf("compensate must use PATCH with positive timeoutMs: %+v", m.Spec.Compensate)
	}
	if m.Spec.DriftCheck == nil || m.Spec.DriftCheck.Mode != "strict_cas" || strings.TrimSpace(m.Spec.DriftCheck.Expression) == "" {
		t.Fatalf("expected strict_cas driftCheck with non-empty expression: %+v", m.Spec.DriftCheck)
	}
	if m.Spec.Audit == nil || !slices.Contains(m.Spec.Audit.RedactFields, "$.headers.Authorization") {
		t.Fatalf("expected $.headers.Authorization in audit.redactFields: %+v", m.Spec.Audit)
	}
}

func TestStrictWireShapeMockForNotion(t *testing.T) {
	srv, st := newStrictNotionMock(t, false, false)
	defer srv.Close()

	pagePath := "/v1/pages/" + testNotionPageID
	auth := "Bearer " + testNotionAPIToken

	cases := []struct {
		name        string
		method      string
		path        string
		auth        string
		version     string
		contentType string
		body        string
		wantStatus  int
	}{
		{"missing_auth_401", http.MethodGet, pagePath, "", testNotionVersion, "", "", http.StatusUnauthorized},
		{"wrong_token_401", http.MethodGet, pagePath, "Bearer wrong_token", testNotionVersion, "", "", http.StatusUnauthorized},
		{"missing_notion_version_400", http.MethodGet, pagePath, auth, "", "", "", http.StatusBadRequest},
		{"unexpected_query_400", http.MethodGet, pagePath + "?extra=1", auth, testNotionVersion, "", "", http.StatusBadRequest},
		{"invalid_uuid_400", http.MethodGet, "/v1/pages/not-a-uuid", auth, testNotionVersion, "", "", http.StatusBadRequest},
		{"unknown_page_404", http.MethodGet, "/v1/pages/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", auth, testNotionVersion, "", "", http.StatusNotFound},
		{"unknown_endpoint_404", http.MethodGet, "/v1/databases/" + testNotionPageID, auth, testNotionVersion, "", "", http.StatusNotFound},
		{"post_page_405", http.MethodPost, pagePath, auth, testNotionVersion, "application/json", `{"archived":true}`, http.StatusMethodNotAllowed},
		{"delete_page_405", http.MethodDelete, pagePath, auth, testNotionVersion, "", "", http.StatusMethodNotAllowed},
		{"patch_missing_content_type_400", http.MethodPatch, pagePath, auth, testNotionVersion, "", `{"archived":true}`, http.StatusBadRequest},
		{"patch_unknown_field_400", http.MethodPatch, pagePath, auth, testNotionVersion, "application/json", `{"archived":true,"extra":1}`, http.StatusBadRequest},
		{"get_page_200", http.MethodGet, pagePath, auth, testNotionVersion, "", "", http.StatusOK},
		{"patch_archive_200", http.MethodPatch, pagePath, auth, testNotionVersion, "application/json", `{"archived":true}`, http.StatusOK},
		{"patch_unarchive_200", http.MethodPatch, pagePath, auth, testNotionVersion, "application/json", `{"archived":false}`, http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader *strings.Reader
			if tc.body != "" {
				bodyReader = strings.NewReader(tc.body)
			} else {
				bodyReader = strings.NewReader("")
			}
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, bodyReader)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			if tc.version != "" {
				req.Header.Set("Notion-Version", tc.version)
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("do request: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("%s %s: got HTTP %d, want %d", tc.method, tc.path, resp.StatusCode, tc.wantStatus)
			}
		})
	}

	if archived, _ := st.snapshot(); archived {
		t.Fatalf("expected page archived state restored to false, got true")
	}
}

func TestNotionManifestRollbackAndDriftCAS(t *testing.T) {
	t.Setenv("SAGAD_SECRET_NOTION_API_TOKEN", testNotionAPIToken)
	input := map[string]any{"page_id": testNotionPageID}

	t.Run("roundtrip_restores_prior_state_and_redacts_secret", func(t *testing.T) {
		srv, st := newStrictNotionMock(t, false, false)
		defer srv.Close()

		manifest, store, exec := newNotionTestRuntime(t, srv.URL, testNotionAPIToken)
		ctx := context.Background()
		runID := "notion_roundtrip_1"

		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: manifest.Metadata.Name,
			Input:    input,
		})
		if err != nil {
			t.Fatalf("ExecuteToolCall: %v", err)
		}
		if res.State != saga.StateCommitted {
			t.Fatalf("expected COMMITTED, got %s", res.State)
		}
		if archived, _ := st.snapshot(); !archived {
			t.Fatalf("expected page to be archived after forward")
		}

		rb, err := exec.RollbackRun(ctx, runID, "verifier", "roundtrip verify")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
			t.Fatalf("expected COMPENSATED with dlq=0, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		if archived, _ := st.snapshot(); archived {
			t.Fatalf("expected page archived state restored to false after rollback")
		}

		var events []*ledger.AuditEvent
		if err := store.WithTx(ctx, func(tx ledger.Tx) error {
			var txErr error
			events, txErr = tx.ListAuditEvents(ctx, runID)
			return txErr
		}); err != nil {
			t.Fatalf("ListAuditEvents: %v", err)
		}
		for _, ev := range events {
			if strings.Contains(string(ev.PayloadJSON), testNotionAPIToken) {
				t.Fatalf("audit event leaked raw Notion API token: %s", string(ev.PayloadJSON))
			}
		}
	})

	t.Run("strict_cas_drift_routes_to_dlq", func(t *testing.T) {
		srv, st := newStrictNotionMock(t, false, false)
		defer srv.Close()

		manifest, store, exec := newNotionTestRuntime(t, srv.URL, testNotionAPIToken)
		ctx := context.Background()
		runID := "notion_drift_1"

		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: manifest.Metadata.Name,
			Input:    input,
		})
		if err != nil {
			t.Fatalf("ExecuteToolCall: %v", err)
		}
		if res.State != saga.StateCommitted {
			t.Fatalf("expected COMMITTED, got %s", res.State)
		}

		// Simulate out-of-band human edit on Notion before compensation runs.
		st.setExternalState(false, "2026-12-30T10:05:00.000Z")
		patchesBeforeRollback := st.countMethod(http.MethodPatch)

		rb, err := exec.RollbackRun(ctx, runID, "verifier", "drift detection rollback")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount != 1 {
			t.Fatalf("expected PARTIALLY_COMPENSATED with dlq=1, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		if patchesAfter := st.countMethod(http.MethodPatch); patchesAfter != patchesBeforeRollback {
			t.Fatalf("expected 0 PATCH requests after drift detected, got %d new PATCHes", patchesAfter-patchesBeforeRollback)
		}

		var step *ledger.Step
		var dlqEntries []*ledger.DLQEntry
		if err := store.WithTx(ctx, func(tx ledger.Tx) error {
			var txErr error
			step, txErr = tx.GetStep(ctx, runID, res.StepSeq)
			if txErr != nil {
				return txErr
			}
			dlqEntries, txErr = tx.ListDLQEntries(ctx, true)
			return txErr
		}); err != nil {
			t.Fatalf("inspect ledger: %v", err)
		}
		if saga.StepState(step.State) != saga.StateCompensationFailedDLQ {
			t.Fatalf("expected step state %s, got %s", saga.StateCompensationFailedDLQ, step.State)
		}
		if len(dlqEntries) != 1 {
			t.Fatalf("expected 1 unresolved DLQ entry, got %d", len(dlqEntries))
		}
	})

	t.Run("verify_run_happy_path_and_lying_undo", func(t *testing.T) {
		honestSrv, _ := newStrictNotionMock(t, false, false)
		defer honestSrv.Close()
		rep, err := Run(context.Background(), Options{
			Mode:         ModeManifest,
			ManifestPath: notionManifestPath(),
			TargetURL:    honestSrv.URL,
			Input:        input,
		})
		if err != nil {
			t.Fatalf("Run honest error: %v", err)
		}
		if len(rep.Phases) == 0 || rep.Phases[0].Phase != "HAPPY_PATH_ROUNDTRIP" || rep.Phases[0].Status != StatusPass {
			t.Fatalf("expected HAPPY_PATH_ROUNDTRIP to PASS on honest mock:\n%s", rep.FormatTable())
		}

		lyingSrv, _ := newStrictNotionMock(t, false, true)
		defer lyingSrv.Close()
		lyingRep, err := Run(context.Background(), Options{
			Mode:         ModeManifest,
			ManifestPath: notionManifestPath(),
			TargetURL:    lyingSrv.URL,
			Input:        input,
		})
		if err != nil {
			t.Fatalf("Run lying error: %v", err)
		}
		if lyingRep.AllPassed {
			t.Fatalf("expected lying undo notion mock to fail verify.Run")
		}
	})
}
