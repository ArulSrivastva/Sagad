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
	testOktaAPIToken   = "okta_mock_secret_token_987654" //nolint:gosec // G101: mock test fixture value.
	testOktaDomain     = "example.okta.com"
	testOktaGroupID    = "00g1a2b3c4d5e6f7g8h9"
	testOktaUserID     = "00u1a2b3c4d5e6f7g8h9"
	testOktaExistingID = "00u9z8y7x6w5v4u3t2s1"
	testOktaGroupPath  = "/api/v1/groups/" + testOktaGroupID + "/users"
	testOktaMemberPath = testOktaGroupPath + "/" + testOktaUserID
)

type recordedOktaReq struct {
	Method string
	Path   string
	Auth   string
	Accept string
	Body   string
}

type oktaMockState struct {
	mu       sync.Mutex
	members  []string
	requests []recordedOktaReq
}

func (s *oktaMockState) snapshotMembers() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.members)
}

func (s *oktaMockState) snapshotRequests() []recordedOktaReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

func (s *oktaMockState) countMethod(method string) int {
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

// revertMembershipVersion simulates the group returning to its preflight
// membership state before rollback, so strict_cas must halt compensation.
func (s *oktaMockState) revertToPreflight() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.members = slices.DeleteFunc(s.members, func(id string) bool { return id == testOktaUserID })
}

func newStrictOktaMock(t *testing.T, initialMembers []string, lyingUndo bool) (*httptest.Server, *oktaMockState) {
	t.Helper()
	st := &oktaMockState{members: slices.Clone(initialMembers)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		req := recordedOktaReq{
			Method: r.Method,
			Path:   r.URL.Path,
			Auth:   r.Header.Get("Authorization"),
			Accept: r.Header.Get("Accept"),
			Body:   string(rawBody),
		}
		st.mu.Lock()
		st.requests = append(st.requests, req)
		st.mu.Unlock()

		reject := func(code int, reason string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{"errorSummary": reason})
		}
		if req.Auth != "SSWS "+testOktaAPIToken {
			reject(http.StatusUnauthorized, "missing or invalid Authorization")
			return
		}
		if req.Accept != "application/json" {
			reject(http.StatusNotAcceptable, "Accept must be application/json")
			return
		}
		if r.URL.RawQuery != "" {
			reject(http.StatusBadRequest, "unexpected query string")
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == testOktaGroupPath:
			if len(rawBody) != 0 {
				reject(http.StatusBadRequest, "GET must not carry a request body")
				return
			}
			ids := st.snapshotMembers()
			users := make([]map[string]any, 0, len(ids))
			for _, id := range ids {
				users = append(users, map[string]any{"id": id, "status": "ACTIVE"})
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"users": users})
		case r.Method == http.MethodPut && r.URL.Path == testOktaMemberPath:
			if len(rawBody) != 0 {
				reject(http.StatusBadRequest, "PUT membership must not carry a request body")
				return
			}
			st.mu.Lock()
			if !slices.Contains(st.members, testOktaUserID) {
				st.members = append(st.members, testOktaUserID)
			}
			st.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == testOktaMemberPath:
			if len(rawBody) != 0 {
				reject(http.StatusBadRequest, "DELETE membership must not carry a request body")
				return
			}
			if !lyingUndo {
				st.mu.Lock()
				st.members = slices.DeleteFunc(st.members, func(id string) bool { return id == testOktaUserID })
				st.mu.Unlock()
			}
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path != testOktaGroupPath && r.URL.Path != testOktaMemberPath:
			reject(http.StatusNotFound, "unknown group or membership path")
		default:
			reject(http.StatusMethodNotAllowed, "method not allowed")
		}
	}))
	return srv, st
}

func oktaManifestPath() string {
	return filepath.Join("..", "..", "..", "compensators", "okta", "group_membership.yaml")
}

func oktaManifestWithTarget(t *testing.T, targetURL string) string {
	t.Helper()
	raw, err := os.ReadFile(oktaManifestPath())
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://{{ .input.org_domain }}"
	if !strings.Contains(string(raw), origin) {
		t.Fatalf("manifest does not use %s", origin)
	}
	path := filepath.Join(t.TempDir(), "group_membership.yaml")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), origin, targetURL)), 0o600); err != nil { //nolint:gosec // Written to t.TempDir().
		t.Fatal(err)
	}
	return path
}

func newOktaTestRuntime(t *testing.T, targetURL, apiToken string) (*ocs.Manifest, *runner.Runner, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	targetManifest, errs := ocs.ValidateFile(oktaManifestWithTarget(t, targetURL))
	if len(errs) > 0 {
		t.Fatalf("okta manifest validation failed: %v", errs)
	}
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "okta_verify.db"))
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
	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("o", 32)))
	if err != nil {
		t.Fatalf("NewChainRecorder: %v", err)
	}
	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{targetManifest.Metadata.Name: targetManifest}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "okta-group-add", Tool: targetManifest.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)
	return targetManifest, r, exec
}

func oktaInput() map[string]any {
	return map[string]any{
		"org_domain": testOktaDomain,
		"group_id":   testOktaGroupID,
		"user_id":    testOktaUserID,
	}
}

func TestOktaManifestValidates(t *testing.T) {
	m, errs := ocs.ValidateFile(oktaManifestPath())
	if len(errs) > 0 {
		t.Fatalf("expected valid okta manifest, got errors: %v", errs)
	}
	if m.Spec.Driver != ocs.DriverHTTP || m.Spec.Reversibility != ocs.ReversibilityReversible {
		t.Fatalf("expected reversible http driver, got %s/%s", m.Spec.Driver, m.Spec.Reversibility)
	}
	if m.Spec.CredentialRef != "secret://okta/api_token" {
		t.Fatalf("unexpected credentialRef: %s", m.Spec.CredentialRef)
	}
	if m.Spec.Preflight == nil || m.Spec.Preflight.Method != http.MethodGet || m.Spec.Preflight.TimeoutMs <= 0 {
		t.Fatalf("preflight must use GET with positive timeoutMs: %+v", m.Spec.Preflight)
	}
	if m.Spec.Forward == nil || m.Spec.Forward.Method != http.MethodPut || m.Spec.Forward.TimeoutMs <= 0 {
		t.Fatalf("forward must use PUT with positive timeoutMs: %+v", m.Spec.Forward)
	}
	if m.Spec.Compensate == nil || m.Spec.Compensate.Method != http.MethodDelete || m.Spec.Compensate.TimeoutMs <= 0 {
		t.Fatalf("compensate must use DELETE with positive timeoutMs: %+v", m.Spec.Compensate)
	}
	if m.Spec.DriftCheck == nil || m.Spec.DriftCheck.Mode != "strict_cas" ||
		strings.TrimSpace(m.Spec.DriftCheck.Expression) == "" {
		t.Fatalf("expected strict_cas driftCheck with non-empty expression: %+v", m.Spec.DriftCheck)
	}
}

func TestStrictWireShapeMockForOkta(t *testing.T) {
	srv, st := newStrictOktaMock(t, []string{testOktaExistingID}, false)
	defer srv.Close()
	validAuth := "SSWS " + testOktaAPIToken
	cases := []struct {
		name, method, path, auth, accept, body string
		wantStatus                             int
	}{
		{"missing_auth_401", http.MethodGet, testOktaGroupPath, "", "application/json", "", http.StatusUnauthorized},
		{"bearer_scheme_401", http.MethodGet, testOktaGroupPath, "Bearer " + testOktaAPIToken, "application/json", "", http.StatusUnauthorized},
		{"wrong_accept_406", http.MethodGet, testOktaGroupPath, validAuth, "text/plain", "", http.StatusNotAcceptable},
		{"unknown_group_404", http.MethodGet, "/api/v1/groups/unknown/users", validAuth, "application/json", "", http.StatusNotFound},
		{"post_method_405", http.MethodPost, testOktaMemberPath, validAuth, "application/json", "", http.StatusMethodNotAllowed},
		{"get_group_200", http.MethodGet, testOktaGroupPath, validAuth, "application/json", "", http.StatusOK},
		{"put_member_204", http.MethodPut, testOktaMemberPath, validAuth, "application/json", "", http.StatusNoContent},
		{"delete_member_204", http.MethodDelete, testOktaMemberPath, validAuth, "application/json", "", http.StatusNoContent},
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
	if got := st.snapshotMembers(); !reflect.DeepEqual(got, []string{testOktaExistingID}) {
		t.Fatalf("expected members restored to [%s], got %v", testOktaExistingID, got)
	}
}

func TestOktaManifestRollbackAndDriftCAS(t *testing.T) {
	t.Setenv("SAGAD_SECRET_OKTA_API_TOKEN", testOktaAPIToken)
	input := oktaInput()
	wantAuth := "SSWS " + testOktaAPIToken

	t.Run("roundtrip_restores_prior_state", func(t *testing.T) {
		srv, st := newStrictOktaMock(t, []string{testOktaExistingID}, false)
		defer srv.Close()
		manifest, _, exec := newOktaTestRuntime(t, srv.URL, testOktaAPIToken)
		ctx := context.Background()
		runID := "okta_roundtrip_1"
		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID: runID, AgentID: "verifier", ToolName: manifest.Metadata.Name, Input: input,
		})
		if err != nil {
			t.Fatalf("ExecuteToolCall: %v", err)
		}
		if res.State != saga.StateCommitted {
			t.Fatalf("expected COMMITTED, got %s", res.State)
		}
		if got, want := st.snapshotMembers(), []string{testOktaExistingID, testOktaUserID}; !reflect.DeepEqual(got, want) {
			t.Fatalf("after forward: got members %v, want %v", got, want)
		}
		rb, err := exec.RollbackRun(ctx, runID, "verifier", "restore okta group membership")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
			t.Fatalf("expected COMPENSATED with dlq=0, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		if got, want := st.snapshotMembers(), []string{testOktaExistingID}; !reflect.DeepEqual(got, want) {
			t.Fatalf("after rollback: got members %v, want %v", got, want)
		}
		wantSeq := []recordedOktaReq{
			{Method: http.MethodGet, Path: testOktaGroupPath, Auth: wantAuth, Accept: "application/json"},
			{Method: http.MethodPut, Path: testOktaMemberPath, Auth: wantAuth, Accept: "application/json"},
			{Method: http.MethodGet, Path: testOktaGroupPath, Auth: wantAuth, Accept: "application/json"},
			{Method: http.MethodDelete, Path: testOktaMemberPath, Auth: wantAuth, Accept: "application/json"},
		}
		if got := st.snapshotRequests(); !reflect.DeepEqual(got, wantSeq) {
			t.Fatalf("unexpected wire request sequence:\ngot: %+v\nwant: %+v", got, wantSeq)
		}
	})

	t.Run("client_retry_dedup", func(t *testing.T) {
		srv, st := newStrictOktaMock(t, []string{testOktaExistingID}, false)
		defer srv.Close()
		manifest, _, exec := newOktaTestRuntime(t, srv.URL, testOktaAPIToken)
		ctx := context.Background()
		call := gateway.CallRequest{
			RunID: "okta_dedup_1", AgentID: "verifier", ToolName: manifest.Metadata.Name,
			ClientCallKey: "okta_call_key_1", Input: input,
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
		if got := st.countMethod(http.MethodPut); got != 1 {
			t.Fatalf("expected exactly 1 PUT on deduplicated retry, got %d", got)
		}
	})

	t.Run("strict_cas_drift_halts_compensation", func(t *testing.T) {
		srv, st := newStrictOktaMock(t, []string{testOktaExistingID}, false)
		defer srv.Close()
		manifest, _, exec := newOktaTestRuntime(t, srv.URL, testOktaAPIToken)
		ctx := context.Background()
		runID := "okta_drift_1"
		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID: runID, AgentID: "verifier", ToolName: manifest.Metadata.Name, Input: input,
		})
		if err != nil || res.State != saga.StateCommitted {
			t.Fatalf("ExecuteToolCall: state=%v err=%v", res.State, err)
		}
		// Simulate membership returning to its preflight state before rollback.
		st.revertToPreflight()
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
		srv, st := newStrictOktaMock(t, []string{testOktaExistingID}, false)
		defer srv.Close()
		manifest, _, exec := newOktaTestRuntime(t, srv.URL, testOktaAPIToken)
		bad := oktaInput()
		bad["group_id"] = "../other"
		_, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
			RunID: "okta_bad_input", AgentID: "verifier", ToolName: manifest.Metadata.Name, Input: bad,
		})
		if err == nil {
			t.Fatalf("expected schema validation error for path traversal group_id")
		}
		if len(st.snapshotRequests()) != 0 {
			t.Fatalf("expected 0 HTTP requests on invalid input, got %d", len(st.snapshotRequests()))
		}
	})

	t.Run("verify_run_happy_dedup_timeout_pass", func(t *testing.T) {
		srv, st := newStrictOktaMock(t, []string{testOktaExistingID}, false)
		defer srv.Close()
		rep, err := Run(context.Background(), Options{
			Mode: ModeManifest, ManifestPath: oktaManifestWithTarget(t, srv.URL), TargetURL: srv.URL, Input: input,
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
		srv, _ := newStrictOktaMock(t, []string{testOktaExistingID}, true)
		defer srv.Close()
		rep, err := Run(context.Background(), Options{
			Mode: ModeManifest, ManifestPath: oktaManifestWithTarget(t, srv.URL), TargetURL: srv.URL, Input: input,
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
		srv, _ := newStrictOktaMock(t, []string{testOktaExistingID}, false)
		defer srv.Close()
		wrongToken := "wrong_secret_should_not_leak"
		manifest, r, _ := newOktaTestRuntime(t, srv.URL, wrongToken)
		_, err := r.RunPreflight(context.Background(), manifest, runner.TemplateContext{Input: input})
		if !errors.Is(err, runner.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied on 401, got %v", err)
		}
		if strings.Contains(err.Error(), wrongToken) {
			t.Fatalf("raw API token leaked in error: %v", err)
		}
		manifest, r, _ = newOktaTestRuntime(t, srv.URL, testOktaAPIToken)
		unknown := oktaInput()
		unknown["group_id"] = "unknowngroup"
		_, err = r.RunPreflight(context.Background(), manifest, runner.TemplateContext{Input: unknown})
		if !errors.Is(err, runner.ErrNonRetryable) {
			t.Fatalf("expected ErrNonRetryable on 404, got %v", err)
		}
	})
}
