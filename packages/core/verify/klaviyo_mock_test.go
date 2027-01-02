package verify

import (
	"context"
	"encoding/json"
	"errors"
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
	testKlaviyoAPIKey       = "pk_klaviyo_mock_secret_key_987654" //nolint:gosec // G101: mock test fixture value.
	testKlaviyoRevision     = "2026-10-15"
	testKlaviyoListID       = "Y6nRLr"
	testKlaviyoExistingID   = "01GDDKASZB8T7H8X2B4A1C2D3E"
	testKlaviyoNewProfileID = "01JKLAVIYOPROFILE000000042"
	testKlaviyoMediaType    = "application/vnd.api+json"
	testKlaviyoRelPath      = "/api/lists/" + testKlaviyoListID + "/relationships/profiles"
)

type recordedKlaviyoReq struct {
	Method      string
	Path        string
	Auth        string
	Accept      string
	ContentType string
	Revision    string
	Body        string
}

type klaviyoRelItem struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type klaviyoRelPayload struct {
	Data []klaviyoRelItem `json:"data"`
}

type klaviyoMockState struct {
	mu       sync.Mutex
	profiles []string
	requests []recordedKlaviyoReq
	rejects  []string
}

func (s *klaviyoMockState) snapshotProfiles() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]string, len(s.profiles))
	copy(cp, s.profiles)
	return cp
}

func (s *klaviyoMockState) setProfiles(ids []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles = make([]string, len(ids))
	copy(s.profiles, ids)
}

func (s *klaviyoMockState) snapshotRequests() []recordedKlaviyoReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]recordedKlaviyoReq, len(s.requests))
	copy(cp, s.requests)
	return cp
}

func (s *klaviyoMockState) countMethod(method string) int {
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

func newStrictKlaviyoMock(t *testing.T, initialProfiles []string, lyingUndo bool) (*httptest.Server, *klaviyoMockState) {
	t.Helper()
	st := &klaviyoMockState{
		profiles: append([]string{}, initialProfiles...),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		req := recordedKlaviyoReq{
			Method:      r.Method,
			Path:        r.URL.Path,
			Auth:        r.Header.Get("Authorization"),
			Accept:      r.Header.Get("Accept"),
			ContentType: r.Header.Get("Content-Type"),
			Revision:    r.Header.Get("revision"),
			Body:        string(rawBody),
		}
		st.mu.Lock()
		st.requests = append(st.requests, req)
		st.mu.Unlock()

		recordReject := func(code int, reason string) {
			st.mu.Lock()
			st.rejects = append(st.rejects, reason)
			st.mu.Unlock()
			w.Header().Set("Content-Type", testKlaviyoMediaType)
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"errors": []map[string]any{{"detail": reason}},
			})
		}

		if req.Auth != "Klaviyo-API-Key "+testKlaviyoAPIKey {
			recordReject(http.StatusUnauthorized, "invalid Authorization header")
			return
		}
		if req.Revision != testKlaviyoRevision {
			recordReject(http.StatusBadRequest, "missing or invalid revision header")
			return
		}
		if req.Accept != testKlaviyoMediaType {
			recordReject(http.StatusNotAcceptable, "missing or invalid Accept header")
			return
		}
		if r.URL.Path != testKlaviyoRelPath || r.URL.RawQuery != "" {
			recordReject(http.StatusNotFound, "unknown list relationship path")
			return
		}

		switch r.Method {
		case http.MethodGet:
			if len(rawBody) != 0 {
				recordReject(http.StatusBadRequest, "GET must not carry a request body")
				return
			}
			ids := st.snapshotProfiles()
			items := make([]klaviyoRelItem, 0, len(ids))
			for _, id := range ids {
				items = append(items, klaviyoRelItem{Type: "profile", ID: id})
			}
			w.Header().Set("Content-Type", testKlaviyoMediaType)
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(klaviyoRelPayload{Data: items})

		case http.MethodPost, http.MethodDelete:
			if req.ContentType != testKlaviyoMediaType {
				recordReject(http.StatusUnsupportedMediaType, "Content-Type must be application/vnd.api+json")
				return
			}
			var payload klaviyoRelPayload
			dec := json.NewDecoder(strings.NewReader(string(rawBody)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&payload); err != nil {
				recordReject(http.StatusBadRequest, "invalid JSON:API payload: "+err.Error())
				return
			}
			if len(payload.Data) == 0 {
				recordReject(http.StatusBadRequest, "data array must not be empty")
				return
			}
			for _, item := range payload.Data {
				if item.Type != "profile" || strings.TrimSpace(item.ID) == "" {
					recordReject(http.StatusBadRequest, "each relationship item must have type=profile and non-empty id")
					return
				}
			}

			if r.Method == http.MethodPost {
				st.mu.Lock()
				for _, item := range payload.Data {
					if !slices.Contains(st.profiles, item.ID) {
						st.profiles = append(st.profiles, item.ID)
					}
				}
				st.mu.Unlock()
			} else if !lyingUndo {
				st.mu.Lock()
				removeSet := make(map[string]bool, len(payload.Data))
				for _, item := range payload.Data {
					removeSet[item.ID] = true
				}
				kept := make([]string, 0, len(st.profiles))
				for _, id := range st.profiles {
					if !removeSet[id] {
						kept = append(kept, id)
					}
				}
				st.profiles = kept
				st.mu.Unlock()
			}
			w.WriteHeader(http.StatusNoContent)

		default:
			recordReject(http.StatusMethodNotAllowed, "method not allowed")
		}
	}))
	return srv, st
}

func klaviyoManifestPath() string {
	return filepath.Join("..", "..", "..", "compensators", "klaviyo", "list_profile_membership.yaml")
}

//nolint:unparam // returns store for symmetry with sibling connector test helpers
func newKlaviyoTestRuntime(t *testing.T, targetURL, apiKey string) (*ocs.Manifest, *ledger.SQLiteStore, *runner.Runner, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	m, errs := ocs.ValidateFile(klaviyoManifestPath())
	if len(errs) > 0 {
		t.Fatalf("klaviyo manifest validation failed: %v", errs)
	}
	targetManifest := cloneManifestWithTarget(m, targetURL)

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "klaviyo_verify.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}

	r := runner.NewRunner(runner.MapSecretProvider{
		Values: map[string]string{targetManifest.Spec.CredentialRef: apiKey},
	})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))

	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatalf("NewChainRecorder: %v", err)
	}
	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{targetManifest.Metadata.Name: targetManifest}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "klaviyo-list-add", Tool: targetManifest.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)
	return targetManifest, store, r, exec
}

func TestKlaviyoManifestValidates(t *testing.T) {
	m, errs := ocs.ValidateFile(klaviyoManifestPath())
	if len(errs) > 0 {
		t.Fatalf("expected valid klaviyo manifest, got errors: %v", errs)
	}
	if m.Spec.Driver != ocs.DriverHTTP {
		t.Fatalf("expected driver http, got %s", m.Spec.Driver)
	}
	if m.Spec.Reversibility != ocs.ReversibilityReversible {
		t.Fatalf("expected reversible, got %s", m.Spec.Reversibility)
	}
	if m.Spec.CredentialRef != "secret://klaviyo/api_key" {
		t.Fatalf("unexpected credentialRef: %s", m.Spec.CredentialRef)
	}
	if m.Spec.Preflight == nil || m.Spec.Preflight.Method != http.MethodGet || m.Spec.Preflight.TimeoutMs <= 0 {
		t.Fatalf("preflight must use GET with positive timeoutMs: %+v", m.Spec.Preflight)
	}
	if m.Spec.Forward == nil || m.Spec.Forward.Method != http.MethodPost || m.Spec.Forward.TimeoutMs <= 0 {
		t.Fatalf("forward must use POST with positive timeoutMs: %+v", m.Spec.Forward)
	}
	if m.Spec.Compensate == nil || m.Spec.Compensate.Method != http.MethodDelete || m.Spec.Compensate.TimeoutMs <= 0 {
		t.Fatalf("compensate must use DELETE with positive timeoutMs: %+v", m.Spec.Compensate)
	}
	if m.Spec.DriftCheck == nil || m.Spec.DriftCheck.Mode != "strict_cas" || strings.TrimSpace(m.Spec.DriftCheck.Expression) == "" {
		t.Fatalf("expected strict_cas driftCheck with non-empty expression: %+v", m.Spec.DriftCheck)
	}
	if m.Spec.Audit == nil || !slices.Contains(m.Spec.Audit.RedactFields, "$.headers.Authorization") {
		t.Fatalf("expected $.headers.Authorization in audit.redactFields: %+v", m.Spec.Audit)
	}
}

func TestStrictWireShapeMockForKlaviyo(t *testing.T) {
	srv, st := newStrictKlaviyoMock(t, []string{testKlaviyoExistingID}, false)
	defer srv.Close()

	validAuth := "Klaviyo-API-Key " + testKlaviyoAPIKey
	validBody := `{"data":[{"type":"profile","id":"` + testKlaviyoNewProfileID + `"}]}`

	cases := []struct {
		name        string
		method      string
		path        string
		auth        string
		accept      string
		contentType string
		revision    string
		body        string
		wantStatus  int
	}{
		{"missing_auth_401", http.MethodGet, testKlaviyoRelPath, "", testKlaviyoMediaType, "", testKlaviyoRevision, "", http.StatusUnauthorized},
		{"bearer_scheme_rejected_401", http.MethodGet, testKlaviyoRelPath, "Bearer " + testKlaviyoAPIKey, testKlaviyoMediaType, "", testKlaviyoRevision, "", http.StatusUnauthorized},
		{"missing_revision_400", http.MethodGet, testKlaviyoRelPath, validAuth, testKlaviyoMediaType, "", "", "", http.StatusBadRequest},
		{"wrong_accept_406", http.MethodGet, testKlaviyoRelPath, validAuth, "application/json", "", testKlaviyoRevision, "", http.StatusNotAcceptable},
		{"unknown_path_404", http.MethodGet, "/api/lists/UNKNOWN/relationships/profiles", validAuth, testKlaviyoMediaType, "", testKlaviyoRevision, "", http.StatusNotFound},
		{"wrong_content_type_415", http.MethodPost, testKlaviyoRelPath, validAuth, testKlaviyoMediaType, "application/json", testKlaviyoRevision, validBody, http.StatusUnsupportedMediaType},
		{"wrong_resource_type_400", http.MethodPost, testKlaviyoRelPath, validAuth, testKlaviyoMediaType, testKlaviyoMediaType, testKlaviyoRevision, `{"data":[{"type":"list","id":"x"}]}`, http.StatusBadRequest},
		{"put_method_405", http.MethodPut, testKlaviyoRelPath, validAuth, testKlaviyoMediaType, testKlaviyoMediaType, testKlaviyoRevision, validBody, http.StatusMethodNotAllowed},
		{"get_profiles_200", http.MethodGet, testKlaviyoRelPath, validAuth, testKlaviyoMediaType, "", testKlaviyoRevision, "", http.StatusOK},
		{"post_profile_204", http.MethodPost, testKlaviyoRelPath, validAuth, testKlaviyoMediaType, testKlaviyoMediaType, testKlaviyoRevision, validBody, http.StatusNoContent},
		{"delete_profile_204", http.MethodDelete, testKlaviyoRelPath, validAuth, testKlaviyoMediaType, testKlaviyoMediaType, testKlaviyoRevision, validBody, http.StatusNoContent},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.body != "" {
				bodyReader = strings.NewReader(tc.body)
			}
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, bodyReader)
			if err != nil {
				t.Fatalf("new request: %v", err)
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
			if tc.revision != "" {
				req.Header.Set("revision", tc.revision)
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

	if got := st.snapshotProfiles(); !reflect.DeepEqual(got, []string{testKlaviyoExistingID}) {
		t.Fatalf("expected profiles restored to %v, got %v", []string{testKlaviyoExistingID}, got)
	}
}

func TestKlaviyoManifestRollbackAndDriftCAS(t *testing.T) {
	t.Setenv("SAGAD_SECRET_KLAVIYO_API_KEY", testKlaviyoAPIKey)

	input := map[string]any{
		"list_id":    testKlaviyoListID,
		"profile_id": testKlaviyoNewProfileID,
	}
	wantAuth := "Klaviyo-API-Key " + testKlaviyoAPIKey
	wantBody := `{"data":[{"type":"profile","id":"` + testKlaviyoNewProfileID + `"}]}`

	t.Run("roundtrip_restores_prior_state", func(t *testing.T) {
		srv, st := newStrictKlaviyoMock(t, []string{testKlaviyoExistingID}, false)
		defer srv.Close()

		manifest, _, _, exec := newKlaviyoTestRuntime(t, srv.URL, testKlaviyoAPIKey)
		ctx := context.Background()
		runID := "klaviyo_roundtrip_1"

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
		wantAfterForward := []string{testKlaviyoExistingID, testKlaviyoNewProfileID}
		if got := st.snapshotProfiles(); !reflect.DeepEqual(got, wantAfterForward) {
			t.Fatalf("after forward: got profiles %v, want %v", got, wantAfterForward)
		}

		rb, err := exec.RollbackRun(ctx, runID, "verifier", "restore klaviyo list membership")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
			t.Fatalf("expected COMPENSATED with dlq=0, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		wantRestored := []string{testKlaviyoExistingID}
		if got := st.snapshotProfiles(); !reflect.DeepEqual(got, wantRestored) {
			t.Fatalf("after rollback: got profiles %v, want %v", got, wantRestored)
		}

		reqs := st.snapshotRequests()
		wantSeq := []recordedKlaviyoReq{
			{Method: http.MethodGet, Path: testKlaviyoRelPath, Auth: wantAuth, Accept: testKlaviyoMediaType, Revision: testKlaviyoRevision},
			{Method: http.MethodPost, Path: testKlaviyoRelPath, Auth: wantAuth, Accept: testKlaviyoMediaType, ContentType: testKlaviyoMediaType, Revision: testKlaviyoRevision, Body: wantBody},
			{Method: http.MethodGet, Path: testKlaviyoRelPath, Auth: wantAuth, Accept: testKlaviyoMediaType, Revision: testKlaviyoRevision},
			{Method: http.MethodDelete, Path: testKlaviyoRelPath, Auth: wantAuth, Accept: testKlaviyoMediaType, ContentType: testKlaviyoMediaType, Revision: testKlaviyoRevision, Body: wantBody},
		}
		if !reflect.DeepEqual(reqs, wantSeq) {
			t.Fatalf("unexpected wire request sequence:\ngot:  %+v\nwant: %+v", reqs, wantSeq)
		}
	})

	t.Run("client_retry_dedup", func(t *testing.T) {
		srv, st := newStrictKlaviyoMock(t, []string{testKlaviyoExistingID}, false)
		defer srv.Close()

		manifest, _, _, exec := newKlaviyoTestRuntime(t, srv.URL, testKlaviyoAPIKey)
		ctx := context.Background()
		runID := "klaviyo_dedup_1"
		callKey := "klaviyo_call_key_1"

		r1, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:         runID,
			AgentID:       "verifier",
			ToolName:      manifest.Metadata.Name,
			ClientCallKey: callKey,
			Input:         input,
		})
		if err != nil {
			t.Fatalf("first ExecuteToolCall: %v", err)
		}
		r2, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:         runID,
			AgentID:       "verifier",
			ToolName:      manifest.Metadata.Name,
			ClientCallKey: callKey,
			Input:         input,
		})
		if err != nil {
			t.Fatalf("retry ExecuteToolCall: %v", err)
		}
		if r1.State != saga.StateCommitted || r2.State != saga.StateCommitted {
			t.Fatalf("expected both calls COMMITTED, got %s and %s", r1.State, r2.State)
		}
		if got := st.countMethod(http.MethodPost); got != 1 {
			t.Fatalf("expected exactly 1 POST on deduplicated retry, got %d", got)
		}
	})

	t.Run("strict_cas_drift_halts_compensation", func(t *testing.T) {
		srv, st := newStrictKlaviyoMock(t, []string{testKlaviyoExistingID}, false)
		defer srv.Close()

		manifest, _, _, exec := newKlaviyoTestRuntime(t, srv.URL, testKlaviyoAPIKey)
		ctx := context.Background()
		runID := "klaviyo_drift_1"

		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: manifest.Metadata.Name,
			Input:    input,
		})
		if err != nil || res.State != saga.StateCommitted {
			t.Fatalf("ExecuteToolCall: state=%v err=%v", res.State, err)
		}

		// Simulate external actor removing the profile before rollback.
		st.setProfiles([]string{testKlaviyoExistingID})

		rb, err := exec.RollbackRun(ctx, runID, "verifier", "drift check test")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.DlqCount == 0 {
			t.Fatalf("expected drift to halt compensation into DLQ, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		if got := st.countMethod(http.MethodDelete); got != 0 {
			t.Fatalf("expected 0 DELETE requests after drift detection, got %d", got)
		}
	})

	t.Run("rejects_invalid_input_path_traversal", func(t *testing.T) {
		srv, st := newStrictKlaviyoMock(t, []string{testKlaviyoExistingID}, false)
		defer srv.Close()

		manifest, _, _, exec := newKlaviyoTestRuntime(t, srv.URL, testKlaviyoAPIKey)
		_, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
			RunID:    "klaviyo_bad_input",
			AgentID:  "verifier",
			ToolName: manifest.Metadata.Name,
			Input: map[string]any{
				"list_id":    "../other",
				"profile_id": testKlaviyoNewProfileID,
			},
		})
		if err == nil {
			t.Fatalf("expected schema validation error for path traversal list_id")
		}
		if len(st.snapshotRequests()) != 0 {
			t.Fatalf("expected 0 HTTP requests on invalid input, got %d", len(st.snapshotRequests()))
		}
	})

	t.Run("verify_run_happy_dedup_timeout_pass", func(t *testing.T) {
		srv, st := newStrictKlaviyoMock(t, []string{testKlaviyoExistingID}, false)
		defer srv.Close()

		rep, err := Run(context.Background(), Options{
			Mode:         ModeManifest,
			ManifestPath: klaviyoManifestPath(),
			TargetURL:    srv.URL,
			Input:        input,
		})
		if err != nil {
			t.Fatalf("verify.Run: %v", err)
		}
		phaseStatus := make(map[PhaseName]PhaseStatus, len(rep.Phases))
		for _, p := range rep.Phases {
			phaseStatus[p.Phase] = p.Status
		}
		for _, ph := range []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup, PhaseMidForwardTimeout} {
			if phaseStatus[ph] != StatusPass {
				t.Fatalf("expected %s PASS, got %s\n%s", ph, phaseStatus[ph], rep.FormatTable())
			}
		}
		for _, req := range st.snapshotRequests() {
			if req.Auth != wantAuth {
				t.Fatalf("expected Authorization %q on %s %s, got %q", wantAuth, req.Method, req.Path, req.Auth)
			}
			if req.Revision != testKlaviyoRevision {
				t.Fatalf("expected revision %q on %s %s, got %q", testKlaviyoRevision, req.Method, req.Path, req.Revision)
			}
		}
	})

	t.Run("verify_run_lying_undo_fails", func(t *testing.T) {
		srv, _ := newStrictKlaviyoMock(t, []string{testKlaviyoExistingID}, true)
		defer srv.Close()

		rep, err := Run(context.Background(), Options{
			Mode:         ModeManifest,
			ManifestPath: klaviyoManifestPath(),
			TargetURL:    srv.URL,
			Input:        input,
		})
		if err != nil {
			t.Fatalf("verify.Run: %v", err)
		}
		if rep.AllPassed {
			t.Fatalf("expected lying undo mock to fail verify.Run:\n%s", rep.FormatTable())
		}
		foundFail := false
		for _, p := range rep.Phases {
			if p.Phase == PhaseHappyPathRoundtrip && p.Status == StatusFail {
				foundFail = true
				break
			}
		}
		if !foundFail {
			t.Fatalf("expected HAPPY_PATH_ROUNDTRIP FAIL on lying undo:\n%s", rep.FormatTable())
		}
	})

	t.Run("http_error_responses_fail_closed_and_redact_secret", func(t *testing.T) {
		srv, _ := newStrictKlaviyoMock(t, []string{testKlaviyoExistingID}, false)
		defer srv.Close()

		wrongKey := "pk_wrong_secret_should_not_leak"
		manifest, _, r, _ := newKlaviyoTestRuntime(t, srv.URL, wrongKey)
		_, err := r.RunPreflight(context.Background(), manifest, runner.TemplateContext{Input: input})
		if !errors.Is(err, runner.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied on 401, got %v", err)
		}
		if strings.Contains(err.Error(), wrongKey) {
			t.Fatalf("raw API key leaked in error: %v", err)
		}

		manifest, _, r, _ = newKlaviyoTestRuntime(t, srv.URL, testKlaviyoAPIKey)
		_, err = r.RunPreflight(context.Background(), manifest, runner.TemplateContext{
			Input: map[string]any{
				"list_id":    "UNKNOWN_LIST",
				"profile_id": testKlaviyoNewProfileID,
			},
		})
		if !errors.Is(err, runner.ErrNonRetryable) {
			t.Fatalf("expected ErrNonRetryable on 404, got %v", err)
		}
	})
}
