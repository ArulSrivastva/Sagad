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
	sentryTestToken = "mock-sentry-token" //nolint:gosec // Test fixture.
	sentryOrg       = "acme-sentry"
	sentryIssueID   = "42"
	sentryPath      = "/api/0/organizations/" + sentryOrg + "/issues/" + sentryIssueID + "/"
)

type sentryMockState struct {
	mu      sync.Mutex
	status  string
	details map[string]any
	calls   []string
	bodies  []string
	rejects []string
}

func (s *sentryMockState) snapshot() (string, map[string]any, []string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status, s.details, append([]string(nil), s.calls...), append([]string(nil), s.bodies...)
}

func (s *sentryMockState) seed(status string, details map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
	s.details = details
}

// newStrictSentryMock serves the two Sentry issue endpoints and rejects
// anything that does not match the documented wire shape.
func newStrictSentryMock(t *testing.T) (*httptest.Server, *sentryMockState) {
	t.Helper()
	state := &sentryMockState{status: "unresolved"}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()

		state.calls = append(state.calls, r.Method)

		if r.Header.Get("Authorization") != "Bearer "+sentryTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != sentryPath || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		switch r.Method {
		case http.MethodGet:
			body, err := io.ReadAll(r.Body)
			if err != nil || len(body) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		case http.MethodPut:
			if r.Header.Get("Content-Type") != "application/json" {
				state.rejects = append(state.rejects, "400 content-type "+r.Header.Get("Content-Type"))
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var payload struct {
				Status        string         `json:"status"`
				StatusDetails map[string]any `json:"statusDetails"`
			}
			decoder := json.NewDecoder(strings.NewReader(string(raw)))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&payload); err != nil {
				state.rejects = append(state.rejects, "400 decode "+err.Error()+" body="+string(raw))
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if err := decoder.Decode(new(any)); err != io.EOF {
				state.rejects = append(state.rejects, "400 trailing data body="+string(raw))
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if payload.Status != "resolved" && payload.Status != "unresolved" &&
				payload.Status != "ignored" && payload.Status != "resolvedInNextRelease" &&
				payload.Status != "muted" {
				state.rejects = append(state.rejects, "400 status "+payload.Status)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			state.bodies = append(state.bodies, string(raw))
			state.status = payload.Status
			state.details = payload.StatusDetails
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		details := state.details
		if details == nil {
			details = map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":            sentryIssueID,
			"status":        state.status,
			"statusDetails": details,
		})
	}))

	t.Cleanup(server.Close)
	return server, state
}

func newSentryTestRuntime(t *testing.T, targetURL string) (
	*ocs.Manifest, *ledger.SQLiteStore, *gateway.Executor,
) {
	t.Helper()

	ctx := context.Background()
	path := filepath.Join("..", "..", "..", "compensators",
		"sentry", "issue_status_update.yaml")

	m, errs := ocs.ValidateFile(path)
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}

	m = cloneManifestWithTarget(m, targetURL)
	// cloneManifestWithTarget rewrites preflight, forward and compensate; the
	// pre-act probe is not covered, so point it at the test server too.
	if m.Spec.UndoPreflight != nil {
		m.Spec.UndoPreflight.URL = targetURL + sentryPath
	}

	store, err := ledger.NewSQLiteStore(
		ctx, filepath.Join(t.TempDir(), "sentry.db"),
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
			m.Spec.CredentialRef: sentryTestToken,
		},
	})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(
		runner.HTTPDriverConfig{AllowPrivateNetwork: true},
	))

	rec, err := audit.NewChainRecorder(
		[]byte(strings.Repeat("s", 32)),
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
			ID:     "sentry-issue-status",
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

func TestSentryIssueStatusWireContract(t *testing.T) {
	server, _ := newStrictSentryMock(t)
	auth := "Bearer " + sentryTestToken

	cases := []struct {
		name, method, path, auth, contentType, body string
		want                                        int
	}{
		{"missing_auth", "GET", sentryPath, "", "", "", 401},
		{"wrong_auth", "GET", sentryPath, "Bearer wrong", "", "", 401},
		{"wrong_org", "GET", "/api/0/organizations/other/issues/" + sentryIssueID + "/", auth, "", "", 404},
		{"missing_trailing_slash", "GET", "/api/0/organizations/" + sentryOrg + "/issues/" + sentryIssueID, auth, "", "", 404},
		{"unexpected_query", "GET", sentryPath + "?expand=owners", auth, "", "", 404},
		{"unexpected_method", "POST", sentryPath, auth, "", "", 405},
		{"invalid_json", "PUT", sentryPath, auth, "application/json", "{", 400},
		{"unknown_field", "PUT", sentryPath, auth, "application/json", `{"status":"resolved","extra":true}`, 400},
		{"undocumented_status", "PUT", sentryPath, auth, "application/json", `{"status":"closed"}`, 400},
		{"get_issue", "GET", sentryPath, auth, "", "", 200},
		{"resolve_issue", "PUT", sentryPath, auth, "application/json", `{"status":"resolved"}`, 200},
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
				t.Fatalf("got HTTP %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestSentryIssueStatusActAndRollback(t *testing.T) {
	// Only prior states this connector can replay exactly are accepted: a
	// status-only rollback is exact for "unresolved" and a plain "resolved".
	cases := []struct {
		name        string
		priorStatus string
		wantBody    string
	}{
		{name: "restores_unresolved", priorStatus: "unresolved", wantBody: `{"status":"unresolved"}`},
		{name: "restores_resolved", priorStatus: "resolved", wantBody: `{"status":"resolved"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, state := newStrictSentryMock(t)
			state.seed(tc.priorStatus, nil)
			m, store, exec := newSentryTestRuntime(t, server.URL)

			ctx := context.Background()
			runID := "sentry-rollback-" + tc.name

			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:    runID,
				AgentID:  "verifier",
				ToolName: m.Metadata.Name,
				Input: map[string]any{
					"organization_id_or_slug": sentryOrg,
					"issue_id":                sentryIssueID,
					"status":                  "resolved",
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}

			status, _, calls, bodies := state.snapshot()
			if status != "resolved" {
				t.Fatalf("issue was not resolved: %q", status)
			}
			// preflight, pre-act undo probe, forward
			if !slices.Equal(calls, []string{"GET", "GET", "PUT"}) {
				t.Fatalf("unexpected forward calls: %v", calls)
			}
			if !slices.Equal(bodies, []string{`{"status":"resolved"}`}) {
				t.Fatalf("unexpected forward body: %v", bodies)
			}

			rb, err := exec.RollbackRun(ctx, runID, "verifier", "test rollback")
			if err != nil {
				t.Fatal(err)
			}
			if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
				t.Fatalf("rollback failed: %+v", rb)
			}

			status, details, calls, bodies := state.snapshot()
			if status != tc.priorStatus {
				t.Fatalf("issue status restored to %q, want %q", status, tc.priorStatus)
			}
			if details != nil && len(details) != 0 {
				t.Fatalf("unexpected statusDetails after rollback: %#v", details)
			}
			if !slices.Equal(calls, []string{"GET", "GET", "PUT", "GET", "PUT"}) {
				t.Fatalf("unexpected rollback calls: %v", calls)
			}
			if !slices.Equal(bodies, []string{`{"status":"resolved"}`, tc.wantBody}) {
				t.Fatalf("compensate did not replay the preflight status: %v", bodies)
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
				if strings.Contains(string(ev.PayloadJSON), sentryTestToken) {
					t.Fatal("credential leaked into audit records")
				}
			}
		})
	}
}

func TestSentryIssueStatusRefusesUnrestorablePriorState(t *testing.T) {
	// The pre-act probe must reject these before any write is attempted: a
	// status-only rollback would drop the resolution details or could not be
	// replayed at all.
	cases := []struct {
		name        string
		priorStatus string
		priorDetail map[string]any
	}{
		{
			name:        "ignored_with_timed_window",
			priorStatus: "ignored",
			priorDetail: map[string]any{"ignoreDuration": float64(60)},
		},
		{
			name:        "ignored_without_details",
			priorStatus: "ignored",
		},
		{
			name:        "muted",
			priorStatus: "muted",
		},
		{
			name:        "undocumented_status",
			priorStatus: "closed",
		},
		{
			name:        "resolved_in_next_release",
			priorStatus: "resolvedInNextRelease",
		},
		{
			// Only the statusDetails assertion can refuse this one: the status
			// is on the allowlist and the state is a real Sentry state.
			name:        "resolved_with_release_details",
			priorStatus: "resolved",
			priorDetail: map[string]any{"inNextRelease": true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, state := newStrictSentryMock(t)
			state.seed(tc.priorStatus, tc.priorDetail)
			m, _, exec := newSentryTestRuntime(t, server.URL)

			res, err := exec.ExecuteToolCall(
				context.Background(), gateway.CallRequest{
					RunID:    "sentry-refuse-" + tc.name,
					AgentID:  "verifier",
					ToolName: m.Metadata.Name,
					Input: map[string]any{
						"organization_id_or_slug": sentryOrg,
						"issue_id":                sentryIssueID,
						"status":                  "resolved",
					},
				},
			)

			status, _, calls, _ := state.snapshot()
			for _, call := range calls {
				if call == http.MethodPut {
					t.Fatalf("refused prior state was written to: calls=%v", calls)
				}
			}
			if len(calls) < 2 {
				t.Fatalf("pre-act probe did not run: calls=%v", calls)
			}
			if status != tc.priorStatus {
				t.Fatalf("issue was modified: status=%q want %q", status, tc.priorStatus)
			}
			if err == nil && res != nil && res.State == saga.StateCommitted {
				t.Fatal("unrestorable prior state resulted in a committed step")
			}
		})
	}
}

func TestSentryIssueStatusRefusesRollbackAfterDrift(t *testing.T) {
	server, state := newStrictSentryMock(t)
	m, _, exec := newSentryTestRuntime(t, server.URL)

	ctx := context.Background()
	runID := "sentry-drift"

	if _, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
		RunID:    runID,
		AgentID:  "verifier",
		ToolName: m.Metadata.Name,
		Input: map[string]any{
			"organization_id_or_slug": sentryOrg,
			"issue_id":                sentryIssueID,
			"status":                  "resolved",
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Someone else reopens the issue between our write and the rollback.
	state.seed("unresolved", nil)

	rb, err := exec.RollbackRun(ctx, runID, "verifier", "test drift")
	if err != nil {
		t.Fatal(err)
	}
	if rb.Status == string(saga.RunCompensated) || rb.DlqCount == 0 {
		t.Fatalf("rollback overwrote a concurrent change: %+v", rb)
	}

	status, _, calls, bodies := state.snapshot()
	if status != "unresolved" {
		t.Fatalf("concurrent change was overwritten: status=%q", status)
	}
	if !slices.Equal(bodies, []string{`{"status":"resolved"}`}) {
		t.Fatalf("compensate wrote after drift was detected: %v", bodies)
	}
	if len(calls) < 3 || calls[len(calls)-1] == http.MethodPut {
		t.Fatalf("unexpected calls after drift: %v", calls)
	}
}

func TestSentryWriteTemplatesRefuseRestrictedSnapshots(t *testing.T) {
	// The refusal lives in the forward and compensate templates, so it applies
	// on every dispatch path, including an approved step where the pre-act
	// probe is not re-run. These are the exact templates the driver renders.
	path := filepath.Join("..", "..", "..", "compensators",
		"sentry", "issue_status_update.yaml")
	m, errs := ocs.ValidateFile(path)
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}

	cases := []struct {
		name      string
		preflight map[string]any
		wantErr   bool
	}{
		{
			name:      "restorable_snapshot_renders",
			preflight: map[string]any{"status": "unresolved", "statusDetails": map[string]any{}},
		},
		{
			name: "snapshot_with_release_details_is_refused",
			preflight: map[string]any{
				"status":        "resolved",
				"statusDetails": map[string]any{"inNextRelease": true},
			},
			wantErr: true,
		},
		{
			name:      "snapshot_without_status_is_refused",
			preflight: map[string]any{"statusDetails": map[string]any{}},
			wantErr:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for name, tmpl := range map[string]string{
				"forward":    m.Spec.Forward.BodyTemplate,
				"compensate": m.Spec.Compensate.BodyTemplate,
			} {
				_, err := runner.RenderTemplate(tmpl, runner.TemplateContext{
					Input:     map[string]any{"status": "resolved"},
					Preflight: tc.preflight,
					Secret:    runner.SecretData{Value: "token"},
				})
				if tc.wantErr && err == nil {
					t.Fatalf("%s template accepted a restricted snapshot", name)
				}
				if !tc.wantErr && err != nil {
					t.Fatalf("%s template refused a restorable snapshot: %v", name, err)
				}
			}
		})
	}
}

func TestSentryManifestPinsSentryEndpoints(t *testing.T) {
	path := filepath.Join("..", "..", "..", "compensators",
		"sentry", "issue_status_update.yaml")
	m, errs := ocs.ValidateFile(path)
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}

	const wantPrefix = "https://sentry.io/api/0/organizations/"
	urls := map[string]string{
		"preflight":      m.Spec.Preflight.URL,
		"undo_preflight": m.Spec.UndoPreflight.URL,
		"forward":        m.Spec.Forward.URL,
		"compensate":     m.Spec.Compensate.URL,
	}
	for name, url := range urls {
		if !strings.HasPrefix(url, wantPrefix) {
			t.Fatalf("%s url = %q, want prefix %q", name, url, wantPrefix)
		}
		if !strings.HasSuffix(url, "/issues/{{ .input.issue_id }}/") {
			t.Fatalf("%s url = %q, want the issue path", name, url)
		}
	}
	if m.Spec.CredentialRef != "secret://sentry/auth_token" {
		t.Fatalf("credentialRef = %q", m.Spec.CredentialRef)
	}
	if len(m.Spec.Audit.RedactFields) == 0 ||
		m.Spec.Audit.RedactFields[0] != "$.headers.Authorization" {
		t.Fatalf("Authorization is not redacted: %#v", m.Spec.Audit)
	}
}

func TestSentryIssueStatusRejectsUnsafeInput(t *testing.T) {
	cases := []struct {
		name  string
		input map[string]any
	}{
		{
			name: "undocumented_status",
			input: map[string]any{
				"organization_id_or_slug": sentryOrg,
				"issue_id":                sentryIssueID,
				"status":                  "closed",
			},
		},
		{
			name: "missing_org",
			input: map[string]any{
				"issue_id": sentryIssueID,
				"status":   "resolved",
			},
		},
		{
			name: "non_numeric_issue",
			input: map[string]any{
				"organization_id_or_slug": sentryOrg,
				"issue_id":                "../../admin",
				"status":                  "resolved",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, state := newStrictSentryMock(t)
			m, _, exec := newSentryTestRuntime(t, server.URL)

			res, err := exec.ExecuteToolCall(
				context.Background(), gateway.CallRequest{
					RunID:    "sentry-unsafe-" + tc.name,
					AgentID:  "verifier",
					ToolName: m.Metadata.Name,
					Input:    tc.input,
				},
			)

			_, _, calls, _ := state.snapshot()
			if len(calls) != 0 {
				t.Fatalf("unsafe input reached the network: %v", calls)
			}
			if err == nil && res != nil && res.State == saga.StateCommitted {
				t.Fatal("invalid input resulted in a committed step")
			}
		})
	}
}

func TestSentryIssueStatusMalformedPreflight(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"missing_status", `{"id":"` + sentryIssueID + `"}`},
		{"null_status", `{"id":"` + sentryIssueID + `","status":null}`},
		{"empty_status", `{"id":"` + sentryIssueID + `","status":""}`},
		{"numeric_status", `{"id":"` + sentryIssueID + `","status":42}`},
		{"object_status", `{"id":"` + sentryIssueID + `","status":{}}`},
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
							"id":     sentryIssueID,
							"status": "resolved",
						})
					default:
						w.WriteHeader(http.StatusMethodNotAllowed)
					}
				},
			))
			t.Cleanup(server.Close)

			m, _, exec := newSentryTestRuntime(t, server.URL)

			res, err := exec.ExecuteToolCall(
				context.Background(), gateway.CallRequest{
					RunID:    "sentry-malformed-" + tc.name,
					AgentID:  "verifier",
					ToolName: m.Metadata.Name,
					Input: map[string]any{
						"organization_id_or_slug": sentryOrg,
						"issue_id":                sentryIssueID,
						"status":                  "resolved",
					},
				},
			)

			mu.Lock()
			count := putCalls
			mu.Unlock()

			if count != 0 {
				t.Fatalf("unsafe forward operation: %d PUT calls", count)
			}
			if err == nil && res != nil && res.State == saga.StateCommitted {
				t.Fatal("invalid preflight resulted in a committed step")
			}
		})
	}
}
