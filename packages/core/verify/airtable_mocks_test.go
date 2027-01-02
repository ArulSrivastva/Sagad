package verify

import (
	"bytes"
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
	testAirtableToken     = "airtable_test_token_xyz"
	testAirtableBaseID    = "appTestBase123"
	testAirtableTableID   = "tblTestTable456"
	testAirtableRecordID  = "recTestRecord789"
	testAirtableOtherInit = "unrelated-existing-value"
)

type recordedAirtableReq struct {
	Method      string
	Path        string
	Auth        string
	ContentType string
	Accept      string
	Body        string
}

type airtableMockState struct {
	mu sync.Mutex

	baseID   string
	tableID  string
	recordID string
	token    string

	// Current provider state.
	notes any // string or nil
	other string

	// Response-shape controls for snapshot-safety tests.
	omitNotes  bool
	nullNotes  bool
	emptyNotes bool

	// External mutation injection: on the Nth GET, add Notes externally.
	externalAddAfterGet int
	externalAddValue    string

	// Counters.
	getCalls      int
	patchCalls    int
	mutationCalls int
	requests      []recordedAirtableReq

	// Fault injection.
	failNextForward      bool
	forwardFailBefore    bool
	failNextCompensate   bool
	compensateFailBefore bool
}

func (s *airtableMockState) snapshotRequests() []recordedAirtableReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]recordedAirtableReq, len(s.requests))
	copy(cp, s.requests)
	return cp
}

func (s *airtableMockState) snapshotNotes() any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.notes
}

func (s *airtableMockState) snapshotOther() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.other
}

func (s *airtableMockState) patchCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.patchCalls
}

func (s *airtableMockState) mutationCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mutationCalls
}

func (s *airtableMockState) getCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getCalls
}

//nolint:unparam // helper accepts token explicitly for readability across test suites
func newStrictAirtableMock(t *testing.T, token, baseID, tableID, recordID string, initialNotes any, other string) (*httptest.Server, *airtableMockState) {
	t.Helper()
	st := &airtableMockState{
		baseID:   baseID,
		tableID:  tableID,
		recordID: recordID,
		token:    token,
		notes:    initialNotes,
		other:    other,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		bodyBytes, _ := io.ReadAll(r.Body)

		st.mu.Lock()
		rec := recordedAirtableReq{
			Method:      r.Method,
			Path:        r.URL.Path,
			Auth:        auth,
			ContentType: r.Header.Get("Content-Type"),
			Accept:      r.Header.Get("Accept"),
			Body:        string(bodyBytes),
		}
		st.requests = append(st.requests, rec)
		st.mu.Unlock()

		// Auth check.
		if auth != "Bearer "+st.token {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "Unauthorized"})
			return
		}

		expectedPath := "/v0/" + st.baseID + "/" + st.tableID + "/" + st.recordID
		if r.URL.Path != expectedPath {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "Not Found"})
			return
		}

		if r.Method != http.MethodGet && r.Method != http.MethodPatch {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "Method Not Allowed"})
			return
		}

		if r.Method == http.MethodGet {
			st.mu.Lock()
			st.getCalls++
			if st.externalAddAfterGet > 0 && st.getCalls == st.externalAddAfterGet {
				st.omitNotes = false
				st.nullNotes = false
				st.emptyNotes = false
				st.notes = st.externalAddValue
			}
			omit := st.omitNotes
			nullN := st.nullNotes
			emptyN := st.emptyNotes
			notesVal := st.notes
			otherVal := st.other
			st.mu.Unlock()

			fields := map[string]any{}
			if !omit {
				if nullN {
					fields["Notes"] = nil
				} else if emptyN {
					fields["Notes"] = ""
				} else {
					fields["Notes"] = notesVal
				}
			}
			fields["Other"] = otherVal

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":     st.recordID,
				"fields": fields,
			})
			return
		}

		// PATCH
		st.mu.Lock()
		st.patchCalls++
		failFwd := st.failNextForward
		if failFwd {
			st.failNextForward = false
		}
		fwdBefore := st.forwardFailBefore
		failComp := st.failNextCompensate
		if failComp {
			st.failNextCompensate = false
		}
		compBefore := st.compensateFailBefore
		st.mu.Unlock()

		ct := r.Header.Get("Content-Type")
		if !strings.HasPrefix(ct, "application/json") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "bad content type"})
			return
		}

		// Strict JSON decode.
		dec := json.NewDecoder(bytes.NewReader(bodyBytes))
		var raw map[string]any
		if err := dec.Decode(&raw); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "malformed json"})
			return
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "trailing json"})
			return
		}
		if len(raw) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unexpected top-level property"})
			return
		}
		fieldsRaw, ok := raw["fields"]
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "missing fields"})
			return
		}
		fields, ok := fieldsRaw.(map[string]any)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "fields not object"})
			return
		}
		if len(fields) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unexpected field name"})
			return
		}
		notesVal, ok := fields["Notes"]
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "missing Notes"})
			return
		}
		notesStr, ok := notesVal.(string)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "Notes not string"})
			return
		}

		// Fault injection.
		if failFwd {
			if fwdBefore {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "injected forward failure"})
				return
			}
			st.mu.Lock()
			st.notes = notesStr
			st.mutationCalls++
			st.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "injected forward failure after mutation"})
			return
		}
		if failComp {
			if compBefore {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "injected compensate failure"})
				return
			}
			st.mu.Lock()
			st.notes = notesStr
			st.mutationCalls++
			st.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "injected compensate failure after mutation"})
			return
		}

		// Normal mutation.
		st.mu.Lock()
		st.notes = notesStr
		st.mutationCalls++
		st.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": st.recordID,
			"fields": map[string]any{
				"Notes": notesStr,
				"Other": st.snapshotOther(),
			},
		})
	}))

	t.Cleanup(func() { srv.Close() })
	return srv, st
}

func airtableManifestPath() string {
	return filepath.Join("..", "..", "..", "compensators", "airtable", "records_update_notes.yaml")
}

func airtableInput(notes string) map[string]any {
	return map[string]any{
		"base_id":   testAirtableBaseID,
		"table_id":  testAirtableTableID,
		"record_id": testAirtableRecordID,
		"notes":     notes,
	}
}

func airtableManifestWithTarget(t *testing.T, targetURL string) *ocs.Manifest {
	t.Helper()
	m, errs := ocs.ValidateFile(airtableManifestPath())
	if len(errs) > 0 {
		t.Fatalf("airtable manifest validation failed: %v", errs)
	}
	cp := *m
	cp.Spec.Preflight = rewriteOpURL(m.Spec.Preflight, targetURL)
	if m.Spec.UndoPreflight != nil {
		up := *m.Spec.UndoPreflight
		if op := rewriteOpURL(&ocs.Operation{URL: up.URL}, targetURL); op != nil {
			up.URL = op.URL
		}
		cp.Spec.UndoPreflight = &up
	}
	cp.Spec.Forward = rewriteOpURL(m.Spec.Forward, targetURL)
	cp.Spec.Compensate = rewriteOpURL(m.Spec.Compensate, targetURL)
	return &cp
}

//nolint:unparam // helper accepts token explicitly for readability across test suites
func newAirtableTestRuntime(t *testing.T, targetURL, token string, policyAction policy.Action) (*ocs.Manifest, *ledger.SQLiteStore, *runner.Runner, *gateway.Executor, *gate.Service) {
	t.Helper()
	ctx := context.Background()
	m := airtableManifestWithTarget(t, targetURL)

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "airtable_verify.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}

	r := runner.NewRunner(runner.MapSecretProvider{
		Values: map[string]string{m.Spec.CredentialRef: token},
	})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))

	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatalf("NewChainRecorder: %v", err)
	}
	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{m.Metadata.Name: m}
	if policyAction == "" {
		policyAction = policy.ActionAllow
	}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "airtable-update-notes", Tool: m.Metadata.Name, Action: policyAction}},
	}, manifests)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)
	return m, store, r, exec, gateSvc
}

// ---------- Tests ----------

func TestAirtableManifestValidates(t *testing.T) {
	m, errs := ocs.ValidateFile(airtableManifestPath())
	if len(errs) > 0 {
		t.Fatalf("expected valid airtable manifest, got errors: %v", errs)
	}
	if m.Spec.Driver != ocs.DriverHTTP {
		t.Fatalf("expected driver http, got %q", m.Spec.Driver)
	}
	if m.Spec.Reversibility != ocs.ReversibilityReversible {
		t.Fatalf("expected reversibility reversible, got %q", m.Spec.Reversibility)
	}
	if m.Spec.CredentialRef != "secret://airtable/api_key" {
		t.Fatalf("unexpected credentialRef: %q", m.Spec.CredentialRef)
	}
	envName, err := runner.SecretRefToEnvVar(m.Spec.CredentialRef)
	if err != nil || envName != "SAGAD_SECRET_AIRTABLE_API_KEY" {
		t.Fatalf("expected SAGAD_SECRET_AIRTABLE_API_KEY, got %q err=%v", envName, err)
	}
	if m.Spec.Preflight == nil || m.Spec.Preflight.Method != http.MethodGet || m.Spec.Preflight.TimeoutMs <= 0 {
		t.Fatalf("preflight must use GET with positive timeoutMs: %+v", m.Spec.Preflight)
	}
	if m.Spec.UndoPreflight == nil || m.Spec.UndoPreflight.Method != http.MethodGet || m.Spec.UndoPreflight.TimeoutMs <= 0 {
		t.Fatalf("undo_preflight must use GET with positive timeoutMs: %+v", m.Spec.UndoPreflight)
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
	if m.Spec.DriftCheck.Expression != "current.prior_notes == forward.applied_notes" {
		t.Fatalf("unexpected drift expression: %q", m.Spec.DriftCheck.Expression)
	}
	if m.Spec.Audit == nil || !slices.Contains(m.Spec.Audit.RedactFields, "$.headers.Authorization") {
		t.Fatalf("expected $.headers.Authorization in audit.redactFields: %+v", m.Spec.Audit)
	}
	// Strict input schema.
	if m.Spec.InputSchema == nil {
		t.Fatal("expected inputSchema")
	}
	if ap, _ := m.Spec.InputSchema["additionalProperties"].(bool); ap {
		t.Fatalf("expected additionalProperties false")
	}
}

func TestStrictWireShapeMockForAirtable(t *testing.T) {
	srv, _ := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
	defer srv.Close()

	auth := "Bearer " + testAirtableToken

	cases := []struct {
		name       string
		method     string
		path       string
		auth       string
		ct         string
		body       string
		wantStatus int
	}{
		{"missing_auth_401", http.MethodGet, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, "", "", "", http.StatusUnauthorized},
		{"wrong_scheme_401", http.MethodGet, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, "Basic " + testAirtableToken, "", "", http.StatusUnauthorized},
		{"wrong_token_401", http.MethodGet, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, "Bearer wrong", "", "", http.StatusUnauthorized},
		{"post_405", http.MethodPost, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, auth, "", "", http.StatusMethodNotAllowed},
		{"put_405", http.MethodPut, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, auth, "", "", http.StatusMethodNotAllowed},
		{"delete_405", http.MethodDelete, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, auth, "", "", http.StatusMethodNotAllowed},
		{"wrong_path_404", http.MethodGet, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/recNope", auth, "", "", http.StatusNotFound},
		{"get_ok_200", http.MethodGet, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, auth, "", "", http.StatusOK},
		{"patch_bad_ct_400", http.MethodPatch, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, auth, "text/plain", `{"fields":{"Notes":"x"}}`, http.StatusBadRequest},
		{"patch_malformed_400", http.MethodPatch, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, auth, "application/json", `{not json`, http.StatusBadRequest},
		{"patch_unknown_prop_400", http.MethodPatch, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, auth, "application/json", `{"fields":{"Notes":"x"},"extra":1}`, http.StatusBadRequest},
		{"patch_unexpected_field_400", http.MethodPatch, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, auth, "application/json", `{"fields":{"Notes":"x","Other":"y"}}`, http.StatusBadRequest},
		{"patch_trailing_400", http.MethodPatch, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, auth, "application/json", `{"fields":{"Notes":"x"}}{"y":1}`, http.StatusBadRequest},
		{"patch_notes_not_string_400", http.MethodPatch, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, auth, "application/json", `{"fields":{"Notes":123}}`, http.StatusBadRequest},
		{"patch_valid_200", http.MethodPatch, "/v0/" + testAirtableBaseID + "/" + testAirtableTableID + "/" + testAirtableRecordID, auth, "application/json", `{"fields":{"Notes":"updated"}}`, http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(tc.method, srv.URL+tc.path, body)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			if tc.ct != "" {
				req.Header.Set("Content-Type", tc.ct)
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
}

func TestAirtableLifecycleRoundtrip(t *testing.T) {
	t.Setenv("SAGAD_SECRET_AIRTABLE_API_KEY", testAirtableToken)

	runLifecycle := func(t *testing.T, originalNotes, updatedNotes string) {
		t.Helper()
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, originalNotes, testAirtableOtherInit)
		defer srv.Close()

		m, _, _, exec, _ := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionAllow)
		ctx := context.Background()
		input := airtableInput(updatedNotes)
		runID := "airtable_roundtrip_1"

		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    input,
		})
		if err != nil {
			t.Fatalf("ExecuteToolCall: %v", err)
		}
		if res.State != saga.StateCommitted {
			t.Fatalf("expected COMMITTED, got %s", res.State)
		}
		if got := st.snapshotNotes(); got != updatedNotes {
			t.Fatalf("after forward: notes got %v, want %v", got, updatedNotes)
		}
		if got := st.snapshotOther(); got != testAirtableOtherInit {
			t.Fatalf("after forward: other changed: %q", got)
		}

		rb, err := exec.RollbackRun(ctx, runID, "verifier", "restore notes")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
			t.Fatalf("expected COMPENSATED dlq=0, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		if got := st.snapshotNotes(); got != originalNotes {
			t.Fatalf("after rollback: notes got %v, want %v", got, originalNotes)
		}
		if got := st.snapshotOther(); got != testAirtableOtherInit {
			t.Fatalf("after rollback: other changed: %q", got)
		}

		// Request sequence: preflight GET, undo_preflight GET, forward PATCH, drift GET, compensate PATCH.
		reqs := st.snapshotRequests()
		wantSeq := []recordedAirtableReq{}
		// We only check methods.
		var methods []string
		for _, r := range reqs {
			methods = append(methods, r.Method)
		}
		wantMethods := []string{http.MethodGet, http.MethodGet, http.MethodPatch, http.MethodGet, http.MethodPatch}
		if !reflect.DeepEqual(methods, wantMethods) {
			t.Fatalf("unexpected method sequence: got %v want %v", methods, wantMethods)
		}
		if st.patchCount() != 2 {
			t.Fatalf("expected 2 PATCH requests, got %d", st.patchCount())
		}
		if st.getCount() != 3 {
			t.Fatalf("expected 3 GET requests, got %d", st.getCount())
		}
		// Auth on all.
		for _, r := range reqs {
			if r.Auth != "Bearer "+testAirtableToken {
				t.Fatalf("bad auth on %s %s: %q", r.Method, r.Path, r.Auth)
			}
		}
		// Content-Type on PATCH.
		for _, r := range reqs {
			if r.Method == http.MethodPatch {
				if !strings.HasPrefix(r.ContentType, "application/json") {
					t.Fatalf("missing content-type on PATCH: %q", r.ContentType)
				}
			}
		}
		// Accept: forward and undo_preflight should be application/json (prior_notes present).
		// Check recorded Accept for PATCH forward (3rd request) and undo_preflight GET (2nd).
		if len(reqs) >= 2 && reqs[1].Accept != "application/json" {
			t.Fatalf("undo_preflight Accept got %q, want application/json", reqs[1].Accept)
		}
		if len(reqs) >= 3 && reqs[2].Accept != "application/json" {
			t.Fatalf("forward Accept got %q, want application/json", reqs[2].Accept)
		}

		// Verify decoded bodies.
		// forward body
		var fwdBody map[string]any
		if err := json.Unmarshal([]byte(reqs[2].Body), &fwdBody); err != nil {
			t.Fatalf("forward body parse: %v", err)
		}
		fields, _ := fwdBody["fields"].(map[string]any)
		if fields["Notes"] != updatedNotes {
			t.Fatalf("forward body notes got %v, want %v", fields["Notes"], updatedNotes)
		}
		// compensate body
		var compBody map[string]any
		if err := json.Unmarshal([]byte(reqs[4].Body), &compBody); err != nil {
			t.Fatalf("compensate body parse: %v", err)
		}
		cfields, _ := compBody["fields"].(map[string]any)
		if cfields["Notes"] != originalNotes {
			t.Fatalf("compensate body notes got %v, want %v", cfields["Notes"], originalNotes)
		}
		_ = wantSeq
	}

	t.Run("plain_text", func(t *testing.T) {
		runLifecycle(t, "original text", "updated text")
	})

	// JSON escaping coverage.
	escapingCases := []struct {
		name string
		orig string
		upd  string
	}{
		{"quotes", `say "hi"`, `reply 'bye'`},
		{"backslash", `a\b`, `c\d`},
		{"newline", "line1\nline2", "line3\r\nline4"},
		{"unicode", "café", "naïve"},
		{"template_like", `{{ .secret.value }}`, `{{ if .x }}y{{ end }}`},
	}
	for _, ec := range escapingCases {
		t.Run("escaping_"+ec.name, func(t *testing.T) {
			runLifecycle(t, ec.orig, ec.upd)
		})
	}
}

func TestAirtableSnapshotSafety(t *testing.T) {
	t.Setenv("SAGAD_SECRET_AIRTABLE_API_KEY", testAirtableToken)

	// Helper to run a gated flow with a missing snapshot. ApproveStep drives
	// the real resume path (Executor.OnApproved -> executeApprovedStep).
	runGated := func(t *testing.T, setup func(*airtableMockState)) {
		t.Helper()
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
		defer srv.Close()
		setup(st)
		m, _, _, exec, gateSvc := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionGateApproval)
		ctx := context.Background()
		runID := "airtable_gate_1"
		_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    airtableInput("updated"),
		})
		var ge *gateway.GateError
		if !errors.As(err, &ge) {
			t.Fatalf("expected AWAITING_GATE, got %v", err)
		}
		approveErr := gateSvc.ApproveStep(ctx, runID, ge.StepSeq, "verifier", "approve")
		if approveErr == nil {
			t.Fatal("expected approval resume to fail for missing snapshot, got nil error")
		}
		if st.patchCount() != 0 {
			t.Fatalf("expected 0 forward PATCH, got %d", st.patchCount())
		}
	}

	t.Run("missing_original_notes_gate_approval_fails", func(t *testing.T) {
		runGated(t, func(st *airtableMockState) {
			st.mu.Lock()
			st.omitNotes = true
			st.mu.Unlock()
		})
	})

	t.Run("external_add_between_preflight_and_undo_preflight", func(t *testing.T) {
		// Preflight omits Notes (missing snapshot), then an external actor adds
		// Notes before the undo_preflight GET. The undo assertion passes, but the
		// missing prior_notes key still fails template render before dispatch.
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "", testAirtableOtherInit)
		defer srv.Close()
		st.mu.Lock()
		st.omitNotes = true
		st.externalAddAfterGet = 2 // 2nd GET is undo_preflight
		st.externalAddValue = "externally-added"
		st.mu.Unlock()

		m, _, _, exec, _ := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionAllow)
		ctx := context.Background()
		_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    "airtable_external_between_1",
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    airtableInput("updated"),
		})
		if err == nil {
			t.Fatal("expected missing-snapshot template failure, got nil error")
		}
		if st.patchCount() != 0 || st.mutationCount() != 0 {
			t.Fatalf("expected zero PATCH/mutations, got PATCH=%d mutations=%d", st.patchCount(), st.mutationCount())
		}
	})

	t.Run("snapshot_missing_while_external_adds", func(t *testing.T) {
		// First preflight omits Notes (missing snapshot), then external actor adds Notes before next GET.
		// Using gate flow: preflight omits; on resume preflight re-runs and now notes present.
		// But mock flags are static; simulate by starting omit then flipping during gate.
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
		defer srv.Close()
		st.mu.Lock()
		st.omitNotes = true
		st.mu.Unlock()

		m, _, _, exec, gateSvc := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionGateApproval)
		ctx := context.Background()
		input := airtableInput("updated")
		runID := "airtable_gate_2"
		_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    input,
		})
		var ge *gateway.GateError
		if !errors.As(err, &ge) {
			t.Fatalf("expected gate, got %v", err)
		}
		// External actor adds Notes before resume.
		st.mu.Lock()
		st.omitNotes = false
		st.notes = "externally-added"
		st.mu.Unlock()
		approveErr := gateSvc.ApproveStep(ctx, runID, ge.StepSeq, "verifier", "approve")
		if !errors.Is(approveErr, runner.ErrDriftDetected) {
			t.Fatalf("expected ErrDriftDetected on gated snapshot drift, got %v", approveErr)
		}
		if st.patchCount() != 0 {
			t.Fatalf("expected 0 forward PATCH, got %d", st.patchCount())
		}
	})

	t.Run("valid_gate_approval_resumes_forward", func(t *testing.T) {
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
		defer srv.Close()

		m, _, _, exec, gateSvc := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionGateApproval)
		ctx := context.Background()
		runID := "airtable_gate_valid_1"
		_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    airtableInput("updated"),
		})
		var ge *gateway.GateError
		if !errors.As(err, &ge) {
			t.Fatalf("expected AWAITING_GATE, got %v", err)
		}
		if st.patchCount() != 0 {
			t.Fatalf("expected 0 PATCH while awaiting gate, got %d", st.patchCount())
		}
		if err := gateSvc.ApproveStep(ctx, runID, ge.StepSeq, "verifier", "approve"); err != nil {
			t.Fatalf("ApproveStep: %v", err)
		}
		if got := st.snapshotNotes(); got != "updated" {
			t.Fatalf("after approved resume: notes got %v, want updated", got)
		}
		if st.patchCount() != 1 {
			t.Fatalf("expected 1 forward PATCH after approval, got %d", st.patchCount())
		}
	})

	t.Run("valid_snapshot_and_undo_preflight", func(t *testing.T) {
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
		defer srv.Close()

		m, _, _, exec, _ := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionAllow)
		ctx := context.Background()
		input := airtableInput("updated")
		runID := "airtable_valid_1"
		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    input,
		})
		if err != nil {
			t.Fatalf("ExecuteToolCall: %v", err)
		}
		if res.State != saga.StateCommitted {
			t.Fatalf("expected COMMITTED, got %s", res.State)
		}
		// undo_preflight should have been recorded with Accept application/json
		reqs := st.snapshotRequests()
		if len(reqs) < 2 {
			t.Fatalf("expected at least 2 requests, got %d", len(reqs))
		}
		if reqs[1].Accept != "application/json" {
			t.Fatalf("undo_preflight Accept got %q, want application/json", reqs[1].Accept)
		}
	})

	// Empty/null normal undo_preflight assertion behavior (non-gated).
	t.Run("empty_notes_assertion_rejects", func(t *testing.T) {
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "", testAirtableOtherInit)
		defer srv.Close()
		st.mu.Lock()
		st.emptyNotes = true
		st.mu.Unlock()

		m, _, _, exec, _ := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionAllow)
		ctx := context.Background()
		input := airtableInput("updated")
		_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    "airtable_empty_1",
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    input,
		})
		if err == nil {
			t.Fatal("expected error for empty original notes")
		}
		if st.patchCount() != 0 {
			t.Fatalf("expected 0 PATCH, got %d", st.patchCount())
		}
	})

	t.Run("null_notes_assertion_rejects", func(t *testing.T) {
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, nil, testAirtableOtherInit)
		defer srv.Close()
		st.mu.Lock()
		st.nullNotes = true
		st.mu.Unlock()

		m, _, _, exec, _ := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionAllow)
		ctx := context.Background()
		input := airtableInput("updated")
		_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    "airtable_null_1",
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    input,
		})
		if err == nil {
			t.Fatal("expected error for null original notes")
		}
		if st.patchCount() != 0 {
			t.Fatalf("expected 0 PATCH, got %d", st.patchCount())
		}
	})
}

func TestAirtableGatedSnapshotMatrix(t *testing.T) {
	t.Setenv("SAGAD_SECRET_AIRTABLE_API_KEY", testAirtableToken)

	cases := []struct {
		name              string
		initialNotes      any
		setShape          func(*airtableMockState)
		wantApproveErr    bool
		wantStep          saga.StepState
		wantForwardPatch  int
		wantPostApprove   any
		wantFinalNotes    any
		wantSnapshotValue any
		wantSnapshotKey   bool
	}{
		{
			name:         "empty_string_original",
			initialNotes: "",
			setShape: func(st *airtableMockState) {
				st.mu.Lock()
				st.emptyNotes = true
				st.mu.Unlock()
			},
			wantStep:          saga.StateCommitted,
			wantForwardPatch:  1,
			wantPostApprove:   "updated",
			wantFinalNotes:    "",
			wantSnapshotKey:   true,
			wantSnapshotValue: "",
		},
		{
			name:         "null_original",
			initialNotes: nil,
			setShape: func(st *airtableMockState) {
				st.mu.Lock()
				st.nullNotes = true
				st.mu.Unlock()
			},
			wantApproveErr:  true,
			wantStep:        saga.StateFailed,
			wantPostApprove: nil,
			wantFinalNotes:  nil,
			wantSnapshotKey: true,
		},
		{
			name:         "missing_original",
			initialNotes: "",
			setShape: func(st *airtableMockState) {
				st.mu.Lock()
				st.omitNotes = true
				st.mu.Unlock()
			},
			wantApproveErr:  true,
			wantStep:        saga.StateFailed,
			wantPostApprove: "",
			wantFinalNotes:  "",
			wantSnapshotKey: false,
		},
		{
			name:              "valid_string_original",
			initialNotes:      "original",
			wantStep:          saga.StateCommitted,
			wantForwardPatch:  1,
			wantPostApprove:   "updated",
			wantFinalNotes:    "original",
			wantSnapshotKey:   true,
			wantSnapshotValue: "original",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, tc.initialNotes, testAirtableOtherInit)
			defer srv.Close()
			if tc.setShape != nil {
				tc.setShape(st)
			}

			m, store, _, exec, gateSvc := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionGateApproval)
			ctx := context.Background()
			runID := "airtable_gated_matrix_" + tc.name

			_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:    runID,
				AgentID:  "verifier",
				ToolName: m.Metadata.Name,
				Input:    airtableInput("updated"),
			})
			var ge *gateway.GateError
			if !errors.As(err, &ge) {
				t.Fatalf("expected AWAITING_GATE, got %v", err)
			}
			if st.patchCount() != 0 || st.mutationCount() != 0 {
				t.Fatalf("expected zero PATCH/mutations while awaiting gate, got PATCH=%d mutations=%d", st.patchCount(), st.mutationCount())
			}

			// Verify the stored pre-snapshot shape for prior_notes.
			var snap *ledger.PreSnapshot
			if err := store.WithTx(ctx, func(tx ledger.Tx) error {
				var txErr error
				snap, txErr = tx.GetPreSnapshot(ctx, runID, ge.StepSeq)
				return txErr
			}); err != nil {
				t.Fatalf("GetPreSnapshot: %v", err)
			}
			var snapMap map[string]any
			if err := json.Unmarshal(snap.PayloadJSON, &snapMap); err != nil {
				t.Fatalf("decode snapshot: %v", err)
			}
			gotSnap, hasSnapKey := snapMap["prior_notes"]
			if hasSnapKey != tc.wantSnapshotKey {
				t.Fatalf("snapshot prior_notes presence got %v, want %v (payload=%s)", hasSnapKey, tc.wantSnapshotKey, string(snap.PayloadJSON))
			}
			if tc.wantSnapshotKey && !reflect.DeepEqual(gotSnap, tc.wantSnapshotValue) {
				t.Fatalf("snapshot prior_notes got %#v, want %#v", gotSnap, tc.wantSnapshotValue)
			}

			approveErr := gateSvc.ApproveStep(ctx, runID, ge.StepSeq, "verifier", "approve")
			if tc.wantApproveErr {
				if approveErr == nil {
					t.Fatal("expected approval resume to fail, got nil")
				}
			} else if approveErr != nil {
				t.Fatalf("ApproveStep: %v", approveErr)
			}
			if st.patchCount() != tc.wantForwardPatch || st.mutationCount() != tc.wantForwardPatch {
				t.Fatalf("after approval: got PATCH=%d mutations=%d, want %d", st.patchCount(), st.mutationCount(), tc.wantForwardPatch)
			}
			if got := st.snapshotNotes(); !reflect.DeepEqual(got, tc.wantPostApprove) {
				t.Fatalf("after approval: notes got %#v, want %#v", got, tc.wantPostApprove)
			}

			var step *ledger.Step
			if err := store.WithTx(ctx, func(tx ledger.Tx) error {
				var txErr error
				step, txErr = tx.GetStep(ctx, runID, ge.StepSeq)
				return txErr
			}); err != nil {
				t.Fatalf("GetStep: %v", err)
			}
			if saga.StepState(step.State) != tc.wantStep {
				t.Fatalf("step state got %s, want %s", step.State, tc.wantStep)
			}

			// A conforming provider reflects the new value in GET after forward;
			// clear the pre-forward response-shape override before rollback.
			st.mu.Lock()
			st.emptyNotes = false
			st.nullNotes = false
			st.omitNotes = false
			st.mu.Unlock()

			rb, rbErr := exec.RollbackRun(ctx, runID, "verifier", "restore")
			if rbErr != nil {
				t.Fatalf("RollbackRun: %v", rbErr)
			}
			if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
				t.Fatalf("rollback got status=%s dlq=%d, want COMPENSATED dlq=0", rb.Status, rb.DlqCount)
			}
			if got := st.snapshotNotes(); !reflect.DeepEqual(got, tc.wantFinalNotes) {
				t.Fatalf("after rollback: notes got %#v, want %#v", got, tc.wantFinalNotes)
			}
			wantTotalPatches := tc.wantForwardPatch * 2
			if st.patchCount() != wantTotalPatches {
				t.Fatalf("total PATCH got %d, want %d", st.patchCount(), wantTotalPatches)
			}
		})
	}
}

func TestAirtableDrift(t *testing.T) {
	t.Setenv("SAGAD_SECRET_AIRTABLE_API_KEY", testAirtableToken)

	t.Run("external_notes_change_blocks_compensation", func(t *testing.T) {
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
		defer srv.Close()

		m, store, _, exec, _ := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionAllow)
		ctx := context.Background()
		input := airtableInput("updated")
		runID := "airtable_drift_1"

		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    input,
		})
		if err != nil {
			t.Fatalf("ExecuteToolCall: %v", err)
		}
		if res.State != saga.StateCommitted {
			t.Fatalf("expected COMMITTED, got %s", res.State)
		}

		// External modification before rollback.
		st.mu.Lock()
		st.notes = "externally-modified"
		st.mu.Unlock()

		rb, err := exec.RollbackRun(ctx, runID, "verifier", "drift check")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount != 1 {
			t.Fatalf("expected PARTIALLY_COMPENSATED dlq=1, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		if st.patchCount() != 1 {
			t.Fatalf("expected 1 PATCH (forward only), got %d", st.patchCount())
		}
		if got := st.snapshotNotes(); got != "externally-modified" {
			t.Fatalf("notes overwritten: got %v", got)
		}

		// DLQ reason.
		var dlqEntries []*ledger.DLQEntry
		if err := store.WithTx(ctx, func(tx ledger.Tx) error {
			var txErr error
			dlqEntries, txErr = tx.ListDLQEntries(ctx, true)
			return txErr
		}); err != nil {
			t.Fatalf("list dlq: %v", err)
		}
		if len(dlqEntries) != 1 {
			t.Fatalf("expected 1 dlq entry, got %d", len(dlqEntries))
		}
		if dlqEntries[0].Reason != "drift_detected" {
			t.Fatalf("expected drift_detected, got %q", dlqEntries[0].Reason)
		}

		// step state
		var step *ledger.Step
		if err := store.WithTx(ctx, func(tx ledger.Tx) error {
			var txErr error
			step, txErr = tx.GetStep(ctx, runID, res.StepSeq)
			return txErr
		}); err != nil {
			t.Fatalf("get step: %v", err)
		}
		if saga.StepState(step.State) != saga.StateCompensationFailedDLQ {
			t.Fatalf("expected CompensationFailedDLQ, got %s", step.State)
		}
	})

	t.Run("unrelated_field_change_preserved", func(t *testing.T) {
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
		defer srv.Close()

		m, _, _, exec, _ := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionAllow)
		ctx := context.Background()
		input := airtableInput("updated")
		runID := "airtable_drift_2"

		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    input,
		})
		if err != nil {
			t.Fatalf("ExecuteToolCall: %v", err)
		}
		if res.State != saga.StateCommitted {
			t.Fatalf("expected COMMITTED, got %s", res.State)
		}

		// External unrelated field change.
		st.mu.Lock()
		st.other = "externally-changed-other"
		st.mu.Unlock()

		rb, err := exec.RollbackRun(ctx, runID, "verifier", "restore notes")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.Status != string(saga.RunCompensated) {
			t.Fatalf("expected COMPENSATED, got %s (dlq=%d)", rb.Status, rb.DlqCount)
		}
		if got := st.snapshotNotes(); got != "original" {
			t.Fatalf("notes not restored: got %v", got)
		}
		// Unrelated field should remain externally changed (compensation is field-scoped).
		if got := st.snapshotOther(); got != "externally-changed-other" {
			t.Fatalf("unrelated field changed by compensation: got %q", got)
		}
	})
}

func TestAirtableCompensationFaultInjection(t *testing.T) {
	t.Setenv("SAGAD_SECRET_AIRTABLE_API_KEY", testAirtableToken)

	t.Run("fail_before_mutation", func(t *testing.T) {
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
		defer srv.Close()

		m, store, _, exec, _ := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionAllow)
		ctx := context.Background()
		input := airtableInput("updated")
		runID := "airtable_fault_before_1"

		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    input,
		})
		if err != nil {
			t.Fatalf("ExecuteToolCall: %v", err)
		}
		if res.State != saga.StateCommitted {
			t.Fatalf("expected COMMITTED, got %s", res.State)
		}

		st.mu.Lock()
		st.failNextCompensate = true
		st.compensateFailBefore = true
		st.mu.Unlock()

		mutationsBefore := st.mutationCount()
		patchesBefore := st.patchCount()

		rb, rbErr := exec.RollbackRun(ctx, runID, "verifier", "fault injection")
		if rbErr != nil {
			t.Fatalf("RollbackRun: %v", rbErr)
		}
		t.Logf("rollback status=%s dlq=%d", rb.Status, rb.DlqCount)

		// Compensation PATCH was attempted.
		if st.patchCount() <= patchesBefore {
			t.Fatalf("expected compensation PATCH attempted, patch count before=%d after=%d", patchesBefore, st.patchCount())
		}
		// No mutation applied by the failing compensate.
		if st.mutationCount() != mutationsBefore {
			t.Fatalf("expected no new mutation (before-mutation failure), before=%d after=%d", mutationsBefore, st.mutationCount())
		}
		// Status partial + dlq.
		if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount < 1 {
			t.Fatalf("expected PARTIALLY_COMPENSATED dlq>=1, got %s dlq=%d", rb.Status, rb.DlqCount)
		}
		// Notes remains updated (compensation did not restore).
		if got := st.snapshotNotes(); got != "updated" {
			t.Fatalf("expected notes to remain updated, got %v", got)
		}

		// DLQ reason.
		var dlqEntries []*ledger.DLQEntry
		if err := store.WithTx(ctx, func(tx ledger.Tx) error {
			var txErr error
			dlqEntries, txErr = tx.ListDLQEntries(ctx, true)
			return txErr
		}); err != nil {
			t.Fatalf("list dlq: %v", err)
		}
		if len(dlqEntries) != 1 {
			t.Fatalf("expected 1 dlq entry, got %d", len(dlqEntries))
		}
		if dlqEntries[0].Reason != "compensation_failed" {
			t.Fatalf("expected DLQ reason compensation_failed, got %q", dlqEntries[0].Reason)
		}

		// The run is terminal (PARTIALLY_COMPENSATED), so a subsequent RollbackRun
		// is a no-op: no new HTTP requests and no extra mutation. Manual DLQ
		// reconciliation is still required.
		patchesAfterFail := st.patchCount()
		getsAfterFail := st.getCount()
		mutationsAfterFail := st.mutationCount()
		rb2, rb2Err := exec.RollbackRun(ctx, runID, "verifier", "retry")
		if rb2Err != nil {
			t.Fatalf("retry RollbackRun: %v", rb2Err)
		}
		if rb2.Status != string(saga.RunPartiallyCompensated) || rb2.DlqCount != 1 {
			t.Fatalf("expected retry to keep PARTIALLY_COMPENSATED dlq=1, got status=%s dlq=%d", rb2.Status, rb2.DlqCount)
		}
		if st.patchCount() != patchesAfterFail || st.getCount() != getsAfterFail || st.mutationCount() != mutationsAfterFail {
			t.Fatalf("expected retry to be a no-op, got PATCH %d->%d GET %d->%d mutations %d->%d",
				patchesAfterFail, st.patchCount(), getsAfterFail, st.getCount(), mutationsAfterFail, st.mutationCount())
		}
	})

	t.Run("fail_after_mutation", func(t *testing.T) {
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
		defer srv.Close()

		m, store, _, exec, _ := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionAllow)
		ctx := context.Background()
		input := airtableInput("updated")
		runID := "airtable_fault_after_1"

		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    input,
		})
		if err != nil {
			t.Fatalf("ExecuteToolCall: %v", err)
		}
		if res.State != saga.StateCommitted {
			t.Fatalf("expected COMMITTED, got %s", res.State)
		}

		st.mu.Lock()
		st.failNextCompensate = true
		st.compensateFailBefore = false
		st.mu.Unlock()

		mutationsBefore := st.mutationCount()

		rb, rbErr := exec.RollbackRun(ctx, runID, "verifier", "fault injection")
		if rbErr != nil {
			t.Fatalf("RollbackRun: %v", rbErr)
		}
		t.Logf("rollback status=%s dlq=%d", rb.Status, rb.DlqCount)

		// Mutation WAS applied by the failing compensate (notes restored to original).
		if st.mutationCount() <= mutationsBefore {
			t.Fatalf("expected mutation applied, before=%d after=%d", mutationsBefore, st.mutationCount())
		}
		// Remote state now has original (compensate applied before failure).
		if got := st.snapshotNotes(); got != "original" {
			t.Fatalf("expected notes restored to original, got %v", got)
		}
		// The mock returned HTTP 400 after applying the write, so the client
		// classifies compensation as failed and routes the step to the DLQ even
		// though the remote state was already restored.
		if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount != 1 {
			t.Fatalf("expected PARTIALLY_COMPENSATED dlq=1, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		var dlqEntries []*ledger.DLQEntry
		if err := store.WithTx(ctx, func(tx ledger.Tx) error {
			var txErr error
			dlqEntries, txErr = tx.ListDLQEntries(ctx, true)
			return txErr
		}); err != nil {
			t.Fatalf("list dlq: %v", err)
		}
		if len(dlqEntries) != 1 || dlqEntries[0].Reason != "compensation_failed" {
			t.Fatalf("expected 1 DLQ entry with reason compensation_failed, got %+v", dlqEntries)
		}

		// Subsequent RollbackRun on the terminal run is a no-op: no extra write
		// and no overwrite of the restored value. Manual DLQ resolution remains.
		patchesAfterFail := st.patchCount()
		mutationsAfterFail := st.mutationCount()
		rb2, rb2Err := exec.RollbackRun(ctx, runID, "verifier", "retry")
		if rb2Err != nil {
			t.Fatalf("retry RollbackRun: %v", rb2Err)
		}
		if rb2.Status != string(saga.RunPartiallyCompensated) || rb2.DlqCount != 1 {
			t.Fatalf("expected retry to keep PARTIALLY_COMPENSATED dlq=1, got status=%s dlq=%d", rb2.Status, rb2.DlqCount)
		}
		if st.patchCount() != patchesAfterFail || st.mutationCount() != mutationsAfterFail {
			t.Fatalf("expected retry to be a no-op, got PATCH %d->%d mutations %d->%d",
				patchesAfterFail, st.patchCount(), mutationsAfterFail, st.mutationCount())
		}
		if got := st.snapshotNotes(); got != "original" {
			t.Fatalf("expected notes to stay restored, got %v", got)
		}
	})
}

func TestAirtableSecretSafety(t *testing.T) {
	t.Run("audit_redact_payload", func(t *testing.T) {
		raw := []byte(`{"headers":{"Authorization":"Bearer ` + testAirtableToken + `"},"input":{"notes":"x"}}`)
		redacted, err := audit.RedactPayload(raw, []string{"$.headers.Authorization"})
		if err != nil {
			t.Fatalf("RedactPayload: %v", err)
		}
		if strings.Contains(string(redacted), testAirtableToken) {
			t.Fatalf("token leaked in redacted payload: %s", string(redacted))
		}
	})

	t.Run("missing_credentials_before_dispatch", func(t *testing.T) {
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
		defer srv.Close()

		ctx := context.Background()
		m := airtableManifestWithTarget(t, srv.URL)
		store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "airtable_cred.db"))
		if err != nil {
			t.Fatalf("NewSQLiteStore: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		if err := store.MigrateUp(ctx); err != nil {
			t.Fatalf("MigrateUp: %v", err)
		}
		// No secret values provided -> EnvSecretProvider fallback would need env; ensure unset.
		t.Setenv("SAGAD_SECRET_AIRTABLE_API_KEY", "")
		r := runner.NewRunner(runner.EnvSecretProvider{})
		r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
		rec, _ := audit.NewChainRecorder([]byte(strings.Repeat("a", 32)))
		coord := saga.NewCoordinator(store, rec)
		manifests := map[string]*ocs.Manifest{m.Metadata.Name: m}
		pe, _ := policy.NewEngine(&policy.Config{
			APIVersion:    "policy.sagad.io/v1alpha1",
			Version:       "verify",
			DefaultAction: "deny",
			Rules:         []policy.Rule{{ID: "airtable", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
		}, manifests)
		gateSvc := gate.NewService(gate.Config{}, store, coord)
		exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)

		input := airtableInput("updated")
		_, err = exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    "airtable_cred_1",
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    input,
		})
		if err == nil {
			t.Fatal("expected error for missing credentials")
		}
		if !strings.Contains(err.Error(), "secret") && !strings.Contains(err.Error(), "SAGAD_SECRET") {
			t.Logf("error: %v", err)
		}
		// No HTTP request may be dispatched without credentials.
		if st.getCount() != 0 || st.patchCount() != 0 {
			t.Fatalf("expected zero HTTP requests without credentials, got GET=%d PATCH=%d", st.getCount(), st.patchCount())
		}
		// Ensure token not leaked (no token set anyway).
		if strings.Contains(err.Error(), testAirtableToken) {
			t.Fatal("token leaked in error")
		}
	})

	t.Run("invalid_input_rejected_by_policy_before_dispatch", func(t *testing.T) {
		srv, st := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
		defer srv.Close()

		m, store, _, exec, _ := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionAllow)
		ctx := context.Background()
		// Invalid: bad record_id pattern and empty notes (minLength 1).
		input := map[string]any{
			"base_id":   testAirtableBaseID,
			"table_id":  testAirtableTableID,
			"record_id": "bad-id",
			"notes":     "",
		}
		_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    "airtable_invalid_1",
			AgentID:  "verifier",
			ToolName: m.Metadata.Name,
			Input:    input,
		})
		if !errors.Is(err, gateway.ErrPolicyDenied) {
			t.Fatalf("expected ErrPolicyDenied from inputSchema validation, got %v", err)
		}
		if st.getCount() != 0 || st.patchCount() != 0 || st.mutationCount() != 0 {
			t.Fatalf("expected zero HTTP requests before dispatch, got GET=%d PATCH=%d mutations=%d", st.getCount(), st.patchCount(), st.mutationCount())
		}
		var step *ledger.Step
		if err := store.WithTx(ctx, func(tx ledger.Tx) error {
			steps, txErr := tx.ListSteps(ctx, "airtable_invalid_1")
			if txErr == nil && len(steps) == 1 {
				step = steps[0]
			}
			return txErr
		}); err != nil {
			t.Fatalf("list steps: %v", err)
		}
		if step == nil || saga.StepState(step.State) != saga.StateDenied {
			t.Fatalf("expected DENIED step, got %+v", step)
		}
	})

	t.Run("http_error_responses", func(t *testing.T) {
		srv, _ := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
		defer srv.Close()

		m, _, r, _, _ := newAirtableTestRuntime(t, srv.URL, testAirtableToken, policy.ActionAllow)
		ctx := context.Background()
		// 401 via wrong token runtime.
		m2 := airtableManifestWithTarget(t, srv.URL)
		r2 := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{m2.Spec.CredentialRef: "wrong_token"}})
		r2.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
		input := airtableInput("updated")
		_, err := r2.RunPreflight(ctx, m2, runner.TemplateContext{Input: input})
		if !errors.Is(err, runner.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied on 401, got %v", err)
		}
		// 404 non-retryable.
		input2 := map[string]any{
			"base_id":   testAirtableBaseID,
			"table_id":  testAirtableTableID,
			"record_id": "recDoesNotExist999",
			"notes":     "updated",
		}
		_, err = r.RunPreflight(ctx, m, runner.TemplateContext{Input: input2})
		// mock returns 404 -> ErrNonRetryable (definite rejection? 404 in definiteRejectionStatuses) -> ErrDefiniteRejection
		if err == nil {
			t.Fatal("expected error on 404")
		}
		t.Logf("404 err: %v", err)
		_ = m
	})
}

func TestAirtableVerifyRun(t *testing.T) {
	t.Setenv("SAGAD_SECRET_AIRTABLE_API_KEY", testAirtableToken)

	srv, _ := newStrictAirtableMock(t, testAirtableToken, testAirtableBaseID, testAirtableTableID, testAirtableRecordID, "original", testAirtableOtherInit)
	defer srv.Close()

	// Temp manifest copy with all URLs pointed at mock.
	tmpDir := t.TempDir()
	tmpManifest := filepath.Join(tmpDir, "airtable.yaml")
	raw, err := os.ReadFile(airtableManifestPath())
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	content := strings.ReplaceAll(string(raw), "https://api.airtable.com", srv.URL)
	if err := os.WriteFile(tmpManifest, []byte(content), 0o600); err != nil { //nolint:gosec // temp file inside t.TempDir()
		t.Fatalf("write temp manifest: %v", err)
	}

	input := airtableInput("updated")
	rep, err := Run(context.Background(), Options{
		Mode:         ModeManifest,
		ManifestPath: tmpManifest,
		TargetURL:    srv.URL,
		Input:        input,
	})
	if err != nil {
		t.Fatalf("verify.Run: %v", err)
	}
	phaseStatus := make(map[PhaseName]PhaseStatus, len(rep.Phases))
	for _, p := range rep.Phases {
		phaseStatus[p.Phase] = p.Status
		t.Logf("phase %s: %s", p.Phase, p.Status)
	}
	if phaseStatus[PhaseHappyPathRoundtrip] != StatusPass {
		t.Fatalf("expected HAPPY_PATH_ROUNDTRIP PASS, got %s\n%s", phaseStatus[PhaseHappyPathRoundtrip], rep.FormatTable())
	}
}
