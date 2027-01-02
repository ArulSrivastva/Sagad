package verify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
	testMailchimpAPIKey = "mailchimp_mock_secret_key_987654" //nolint:gosec // G101: mock test fixture value.
	testMailchimpDC     = "us21"
	testMailchimpListID = "a1b2c3d4e5"
	// MD5-shaped subscriber hash fixture (not a real member).
	testMailchimpHash     = "0123456789abcdef0123456789abcdef"
	testMailchimpTag      = "vip-customer"
	testMailchimpExisting = "newsletter"
	testMailchimpPath     = "/3.0/lists/" + testMailchimpListID + "/members/" + testMailchimpHash + "/tags"
)

type recordedMailchimpReq struct {
	Method      string
	Path        string
	Auth        string
	Accept      string
	ContentType string
	Body        string
}

type mailchimpTag struct {
	Name   string `json:"name"`
	Status string `json:"status,omitempty"`
}

type mailchimpTagPayload struct {
	Tags []mailchimpTag `json:"tags"`
}

type mailchimpMockState struct {
	mu       sync.Mutex
	tags     []string
	requests []recordedMailchimpReq
}

func (s *mailchimpMockState) snapshotTags() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.tags)
}

func (s *mailchimpMockState) setTags(tags []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tags = slices.Clone(tags)
}

func (s *mailchimpMockState) snapshotRequests() []recordedMailchimpReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

func (s *mailchimpMockState) countPostsWithStatus(status string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, req := range s.requests {
		if req.Method == http.MethodPost && strings.Contains(req.Body, `"status":"`+status+`"`) {
			n++
		}
	}
	return n
}

func newStrictMailchimpMock(t *testing.T, initialTags []string, lyingUndo bool) (*httptest.Server, *mailchimpMockState) {
	t.Helper()
	st := &mailchimpMockState{tags: slices.Clone(initialTags)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		req := recordedMailchimpReq{
			Method:      r.Method,
			Path:        r.URL.Path,
			Auth:        r.Header.Get("Authorization"),
			Accept:      r.Header.Get("Accept"),
			ContentType: r.Header.Get("Content-Type"),
			Body:        string(rawBody),
		}
		st.mu.Lock()
		st.requests = append(st.requests, req)
		st.mu.Unlock()

		reject := func(code int, reason string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{"detail": reason})
		}
		if req.Auth != "Bearer "+testMailchimpAPIKey {
			reject(http.StatusUnauthorized, "missing or invalid Authorization")
			return
		}
		if req.Accept != "application/json" {
			reject(http.StatusNotAcceptable, "Accept must be application/json")
			return
		}
		if r.URL.Path != testMailchimpPath || r.URL.RawQuery != "" {
			reject(http.StatusNotFound, "unknown member tags path")
			return
		}
		switch r.Method {
		case http.MethodGet:
			if len(rawBody) != 0 {
				reject(http.StatusBadRequest, "GET must not carry a request body")
				return
			}
			names := st.snapshotTags()
			tags := make([]mailchimpTag, 0, len(names))
			for _, name := range names {
				tags = append(tags, mailchimpTag{Name: name})
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"tags": tags, "total_items": len(tags)})
		case http.MethodPost:
			if req.ContentType != "application/json" {
				reject(http.StatusUnsupportedMediaType, "Content-Type must be application/json")
				return
			}
			var payload mailchimpTagPayload
			dec := json.NewDecoder(strings.NewReader(string(rawBody)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&payload); err != nil {
				reject(http.StatusBadRequest, "invalid tag payload: "+err.Error())
				return
			}
			if len(payload.Tags) == 0 {
				reject(http.StatusBadRequest, "tags array must not be empty")
				return
			}
			for _, tag := range payload.Tags {
				if strings.TrimSpace(tag.Name) == "" || (tag.Status != "active" && tag.Status != "inactive") {
					reject(http.StatusBadRequest, "each tag needs a name and active/inactive status")
					return
				}
			}
			st.mu.Lock()
			for _, tag := range payload.Tags {
				if tag.Status == "active" && !slices.Contains(st.tags, tag.Name) {
					st.tags = append(st.tags, tag.Name)
				}
				if tag.Status == "inactive" && !lyingUndo {
					st.tags = slices.DeleteFunc(st.tags, func(name string) bool { return name == tag.Name })
				}
			}
			st.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			reject(http.StatusMethodNotAllowed, "method not allowed")
		}
	}))
	return srv, st
}

func mailchimpManifestPath() string {
	return filepath.Join("..", "..", "..", "compensators", "mailchimp", "list_member_tag.yaml")
}

func mailchimpManifestWithTarget(t *testing.T, targetURL string) string {
	t.Helper()
	raw, err := os.ReadFile(mailchimpManifestPath())
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://{{ .input.data_center }}.api.mailchimp.com"
	if !strings.Contains(string(raw), origin) {
		t.Fatalf("manifest does not use %s", origin)
	}
	path := filepath.Join(t.TempDir(), "list_member_tag.yaml")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), origin, targetURL)), 0o600); err != nil { //nolint:gosec // Written to t.TempDir().
		t.Fatal(err)
	}
	return path
}

func newMailchimpTestRuntime(t *testing.T, targetURL, apiKey string) (*ocs.Manifest, *runner.Runner, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	targetManifest, errs := ocs.ValidateFile(mailchimpManifestWithTarget(t, targetURL))
	if len(errs) > 0 {
		t.Fatalf("mailchimp manifest validation failed: %v", errs)
	}
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "mailchimp_verify.db"))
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
	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("m", 32)))
	if err != nil {
		t.Fatalf("NewChainRecorder: %v", err)
	}
	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{targetManifest.Metadata.Name: targetManifest}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "mailchimp-tag-add", Tool: targetManifest.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)
	return targetManifest, r, exec
}

func mailchimpInput() map[string]any {
	return map[string]any{
		"data_center":     testMailchimpDC,
		"list_id":         testMailchimpListID,
		"subscriber_hash": testMailchimpHash,
		"tag_name":        testMailchimpTag,
	}
}

func TestMailchimpManifestValidates(t *testing.T) {
	m, errs := ocs.ValidateFile(mailchimpManifestPath())
	if len(errs) > 0 {
		t.Fatalf("expected valid mailchimp manifest, got errors: %v", errs)
	}
	if m.Spec.Driver != ocs.DriverHTTP || m.Spec.Reversibility != ocs.ReversibilityReversible {
		t.Fatalf("expected reversible http driver, got %s/%s", m.Spec.Driver, m.Spec.Reversibility)
	}
	if m.Spec.CredentialRef != "secret://mailchimp/api_key" {
		t.Fatalf("unexpected credentialRef: %s", m.Spec.CredentialRef)
	}
	if m.Spec.Preflight == nil || m.Spec.Preflight.Method != http.MethodGet || m.Spec.Preflight.TimeoutMs <= 0 {
		t.Fatalf("preflight must use GET with positive timeoutMs: %+v", m.Spec.Preflight)
	}
	if m.Spec.Forward == nil || m.Spec.Forward.Method != http.MethodPost || m.Spec.Forward.TimeoutMs <= 0 {
		t.Fatalf("forward must use POST with positive timeoutMs: %+v", m.Spec.Forward)
	}
	if m.Spec.Compensate == nil || m.Spec.Compensate.Method != http.MethodPost || m.Spec.Compensate.TimeoutMs <= 0 {
		t.Fatalf("compensate must use POST with positive timeoutMs: %+v", m.Spec.Compensate)
	}
	if !strings.Contains(m.Spec.Forward.BodyTemplate, `"status":"active"`) ||
		!strings.Contains(m.Spec.Compensate.BodyTemplate, `"status":"inactive"`) {
		t.Fatalf("forward/compensate must toggle tag status active/inactive")
	}
	if m.Spec.DriftCheck == nil || m.Spec.DriftCheck.Mode != "strict_cas" ||
		strings.TrimSpace(m.Spec.DriftCheck.Expression) == "" {
		t.Fatalf("expected strict_cas driftCheck with non-empty expression: %+v", m.Spec.DriftCheck)
	}
}

func TestStrictWireShapeMockForMailchimp(t *testing.T) {
	srv, st := newStrictMailchimpMock(t, []string{testMailchimpExisting}, false)
	defer srv.Close()
	validAuth := "Bearer " + testMailchimpAPIKey
	activeBody := `{"tags":[{"name":"` + testMailchimpTag + `","status":"active"}]}`
	inactiveBody := `{"tags":[{"name":"` + testMailchimpTag + `","status":"inactive"}]}`
	cases := []struct {
		name, method, path, auth, accept, contentType, body string
		wantStatus                                          int
	}{
		{"missing_auth_401", http.MethodGet, testMailchimpPath, "", "application/json", "", "", http.StatusUnauthorized},
		{"wrong_scheme_401", http.MethodGet, testMailchimpPath, "Basic " + testMailchimpAPIKey, "application/json", "", "", http.StatusUnauthorized},
		{"wrong_accept_406", http.MethodGet, testMailchimpPath, validAuth, "text/plain", "", "", http.StatusNotAcceptable},
		{"unknown_path_404", http.MethodGet, "/3.0/lists/unknown/members/" + testMailchimpHash + "/tags", validAuth, "application/json", "", "", http.StatusNotFound},
		{"wrong_content_type_415", http.MethodPost, testMailchimpPath, validAuth, "application/json", "text/plain", activeBody, http.StatusUnsupportedMediaType},
		{"bad_status_400", http.MethodPost, testMailchimpPath, validAuth, "application/json", "application/json", `{"tags":[{"name":"x","status":"paused"}]}`, http.StatusBadRequest},
		{"delete_method_405", http.MethodDelete, testMailchimpPath, validAuth, "application/json", "application/json", activeBody, http.StatusMethodNotAllowed},
		{"get_tags_200", http.MethodGet, testMailchimpPath, validAuth, "application/json", "", "", http.StatusOK},
		{"post_active_204", http.MethodPost, testMailchimpPath, validAuth, "application/json", "application/json", activeBody, http.StatusNoContent},
		{"post_inactive_204", http.MethodPost, testMailchimpPath, validAuth, "application/json", "application/json", inactiveBody, http.StatusNoContent},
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
	if got := st.snapshotTags(); !reflect.DeepEqual(got, []string{testMailchimpExisting}) {
		t.Fatalf("expected tags restored to [%s], got %v", testMailchimpExisting, got)
	}
}

func TestMailchimpManifestRollbackAndDriftCAS(t *testing.T) {
	t.Setenv("SAGAD_SECRET_MAILCHIMP_API_KEY", testMailchimpAPIKey)
	input := mailchimpInput()
	wantAuth := "Bearer " + testMailchimpAPIKey
	activeBody := `{"tags":[{"name":"` + testMailchimpTag + `","status":"active"}]}`
	inactiveBody := `{"tags":[{"name":"` + testMailchimpTag + `","status":"inactive"}]}`

	t.Run("roundtrip_restores_prior_state", func(t *testing.T) {
		srv, st := newStrictMailchimpMock(t, []string{testMailchimpExisting}, false)
		defer srv.Close()
		manifest, _, exec := newMailchimpTestRuntime(t, srv.URL, testMailchimpAPIKey)
		ctx := context.Background()
		runID := "mailchimp_roundtrip_1"
		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID: runID, AgentID: "verifier", ToolName: manifest.Metadata.Name, Input: input,
		})
		if err != nil {
			t.Fatalf("ExecuteToolCall: %v", err)
		}
		if res.State != saga.StateCommitted {
			t.Fatalf("expected COMMITTED, got %s", res.State)
		}
		if got, want := st.snapshotTags(), []string{testMailchimpExisting, testMailchimpTag}; !reflect.DeepEqual(got, want) {
			t.Fatalf("after forward: got tags %v, want %v", got, want)
		}
		rb, err := exec.RollbackRun(ctx, runID, "verifier", "restore mailchimp member tags")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
			t.Fatalf("expected COMPENSATED with dlq=0, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		if got, want := st.snapshotTags(), []string{testMailchimpExisting}; !reflect.DeepEqual(got, want) {
			t.Fatalf("after rollback: got tags %v, want %v", got, want)
		}
		wantSeq := []recordedMailchimpReq{
			{Method: http.MethodGet, Path: testMailchimpPath, Auth: wantAuth, Accept: "application/json"},
			{Method: http.MethodPost, Path: testMailchimpPath, Auth: wantAuth, Accept: "application/json", ContentType: "application/json", Body: activeBody},
			{Method: http.MethodGet, Path: testMailchimpPath, Auth: wantAuth, Accept: "application/json"},
			{Method: http.MethodPost, Path: testMailchimpPath, Auth: wantAuth, Accept: "application/json", ContentType: "application/json", Body: inactiveBody},
		}
		if got := st.snapshotRequests(); !reflect.DeepEqual(got, wantSeq) {
			t.Fatalf("unexpected wire request sequence:\ngot: %+v\nwant: %+v", got, wantSeq)
		}
	})

	t.Run("client_retry_dedup", func(t *testing.T) {
		srv, st := newStrictMailchimpMock(t, []string{testMailchimpExisting}, false)
		defer srv.Close()
		manifest, _, exec := newMailchimpTestRuntime(t, srv.URL, testMailchimpAPIKey)
		ctx := context.Background()
		call := gateway.CallRequest{
			RunID: "mailchimp_dedup_1", AgentID: "verifier", ToolName: manifest.Metadata.Name,
			ClientCallKey: "mailchimp_call_key_1", Input: input,
		}
		r1, err := exec.ExecuteToolCall(ctx, call)
		if err != nil {
			t.Fatalf("first ExecuteToolCall: %v", err)
		}
		r2, err := exec.ExecuteToolCall(ctx, call)
		if err != nil {
			t.Fatalf("retry ExecuteToolCall: %v", err)
		}
		if r1.State != saga.StateCommitted || r2.State != saga.StateCommitted {
			t.Fatalf("expected both calls COMMITTED, got %s and %s", r1.State, r2.State)
		}
		if got := st.countPostsWithStatus("active"); got != 1 {
			t.Fatalf("expected exactly 1 active POST on deduplicated retry, got %d", got)
		}
	})

	t.Run("strict_cas_drift_halts_compensation", func(t *testing.T) {
		srv, st := newStrictMailchimpMock(t, []string{testMailchimpExisting}, false)
		defer srv.Close()
		manifest, _, exec := newMailchimpTestRuntime(t, srv.URL, testMailchimpAPIKey)
		ctx := context.Background()
		runID := "mailchimp_drift_1"
		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID: runID, AgentID: "verifier", ToolName: manifest.Metadata.Name, Input: input,
		})
		if err != nil || res.State != saga.StateCommitted {
			t.Fatalf("ExecuteToolCall: state=%v err=%v", res.State, err)
		}
		// Simulate an external actor deactivating the tag before rollback.
		st.setTags([]string{testMailchimpExisting})
		rb, err := exec.RollbackRun(ctx, runID, "verifier", "drift check test")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.DlqCount == 0 {
			t.Fatalf("expected drift to halt compensation into DLQ, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		if got := st.countPostsWithStatus("inactive"); got != 0 {
			t.Fatalf("expected 0 inactive POSTs after drift detection, got %d", got)
		}
	})

	t.Run("rejects_invalid_input_path_traversal", func(t *testing.T) {
		srv, st := newStrictMailchimpMock(t, []string{testMailchimpExisting}, false)
		defer srv.Close()
		manifest, _, exec := newMailchimpTestRuntime(t, srv.URL, testMailchimpAPIKey)
		bad := mailchimpInput()
		bad["list_id"] = "../other"
		_, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
			RunID: "mailchimp_bad_input", AgentID: "verifier", ToolName: manifest.Metadata.Name, Input: bad,
		})
		if err == nil {
			t.Fatalf("expected schema validation error for path traversal list_id")
		}
		if len(st.snapshotRequests()) != 0 {
			t.Fatalf("expected 0 HTTP requests on invalid input, got %d", len(st.snapshotRequests()))
		}
	})

	t.Run("verify_run_happy_dedup_timeout_pass", func(t *testing.T) {
		srv, st := newStrictMailchimpMock(t, []string{testMailchimpExisting}, false)
		defer srv.Close()
		rep, err := Run(context.Background(), Options{
			Mode: ModeManifest, ManifestPath: mailchimpManifestWithTarget(t, srv.URL), TargetURL: srv.URL, Input: input,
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
		}
	})

	t.Run("verify_run_lying_undo_fails", func(t *testing.T) {
		srv, _ := newStrictMailchimpMock(t, []string{testMailchimpExisting}, true)
		defer srv.Close()
		rep, err := Run(context.Background(), Options{
			Mode: ModeManifest, ManifestPath: mailchimpManifestWithTarget(t, srv.URL), TargetURL: srv.URL, Input: input,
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

	t.Run("auth_errors_do_not_leak_secret", func(t *testing.T) {
		srv, _ := newStrictMailchimpMock(t, []string{testMailchimpExisting}, false)
		defer srv.Close()
		wrongKey := "wrong_secret_should_not_leak"
		manifest, r, _ := newMailchimpTestRuntime(t, srv.URL, wrongKey)
		_, err := r.RunPreflight(context.Background(), manifest, runner.TemplateContext{Input: input})
		if !errors.Is(err, runner.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied on 401, got %v", err)
		}
		if strings.Contains(err.Error(), wrongKey) {
			t.Fatalf("raw API key leaked in error: %v", err)
		}
		manifest, r, _ = newMailchimpTestRuntime(t, srv.URL, testMailchimpAPIKey)
		unknown := mailchimpInput()
		unknown["list_id"] = "unknownlist"
		_, err = r.RunPreflight(context.Background(), manifest, runner.TemplateContext{Input: unknown})
		if !errors.Is(err, runner.ErrNonRetryable) {
			t.Fatalf("expected ErrNonRetryable on 404, got %v", err)
		}
	})
}
