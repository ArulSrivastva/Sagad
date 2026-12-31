package verify

import (
	"context"
	"encoding/json"
	"errors"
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
	testDiscordBotToken = "discord_test_bot_token_123"
	testDiscordGuildID  = "111111111111111111"
	testDiscordUserID   = "222222222222222222"
	testDiscordRoleID   = "333333333333333333"
	testDiscordBaseRole = "444444444444444444"
)

type recordedDiscordReq struct {
	Method string
	Path   string
	Auth   string
}

type discordMockState struct {
	mu       sync.Mutex
	roles    []string
	requests []recordedDiscordReq
}

func (s *discordMockState) snapshotRoles() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]string, len(s.roles))
	copy(cp, s.roles)
	return cp
}

func (s *discordMockState) setRoles(roles []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roles = make([]string, len(roles))
	copy(s.roles, roles)
}

func (s *discordMockState) snapshotRequests() []recordedDiscordReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]recordedDiscordReq, len(s.requests))
	copy(cp, s.requests)
	return cp
}

func (s *discordMockState) countMethod(method string) int {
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

func isDiscordSnowflakeDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func newStrictDiscordMock(t *testing.T, botToken, guildID, userID string, initialRoles []string, lyingUndo bool) (*httptest.Server, *discordMockState) {
	t.Helper()
	st := &discordMockState{
		roles: append([]string{}, initialRoles...),
	}
	memberPath := "/api/v10/guilds/" + guildID + "/members/" + userID
	rolesPrefix := memberPath + "/roles/"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		st.mu.Lock()
		st.requests = append(st.requests, recordedDiscordReq{
			Method: r.Method,
			Path:   r.URL.Path,
			Auth:   auth,
		})
		st.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if auth != "Bot "+botToken {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "401: Unauthorized", "code": 0})
			return
		}
		if len(r.URL.Query()) > 0 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Unexpected query parameters", "code": 50035})
			return
		}

		if r.URL.Path == memberPath {
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "405: Method Not Allowed", "code": 0})
				return
			}
			roles := st.snapshotRoles()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user":  map[string]any{"id": userID},
				"roles": roles,
			})
			return
		}

		if strings.HasPrefix(r.URL.Path, rolesPrefix) {
			roleID := strings.TrimPrefix(r.URL.Path, rolesPrefix)
			if roleID == "" || strings.Contains(roleID, "/") {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "Unknown Role", "code": 10011})
				return
			}
			if !isDiscordSnowflakeDigits(roleID) {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "Invalid Form Body", "code": 50035})
				return
			}
			switch r.Method {
			case http.MethodPut:
				st.mu.Lock()
				if !slices.Contains(st.roles, roleID) {
					st.roles = append(st.roles, roleID)
				}
				st.mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			case http.MethodDelete:
				if !lyingUndo {
					st.mu.Lock()
					kept := make([]string, 0, len(st.roles))
					for _, id := range st.roles {
						if id != roleID {
							kept = append(kept, id)
						}
					}
					st.roles = kept
					st.mu.Unlock()
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "405: Method Not Allowed", "code": 0})
			}
			return
		}

		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "Unknown Member", "code": 10007})
	}))
	return srv, st
}

func discordManifestPath() string {
	return filepath.Join("..", "..", "..", "compensators", "discord", "member_role_add.yaml")
}

func newDiscordTestRuntime(t *testing.T, targetURL, botToken string) (*ocs.Manifest, *ledger.SQLiteStore, *runner.Runner, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	m, errs := ocs.ValidateFile(discordManifestPath())
	if len(errs) > 0 {
		t.Fatalf("discord manifest validation failed: %v", errs)
	}
	targetManifest := cloneManifestWithTarget(m, targetURL)

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "discord_verify.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}

	r := runner.NewRunner(runner.MapSecretProvider{
		Values: map[string]string{targetManifest.Spec.CredentialRef: botToken},
	})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))

	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("d", 32)))
	if err != nil {
		t.Fatalf("NewChainRecorder: %v", err)
	}
	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{targetManifest.Metadata.Name: targetManifest}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "discord-role-add", Tool: targetManifest.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)
	return targetManifest, store, r, exec
}

func TestDiscordManifestValidates(t *testing.T) {
	m, errs := ocs.ValidateFile(discordManifestPath())
	if len(errs) > 0 {
		t.Fatalf("expected valid discord manifest, got errors: %v", errs)
	}
	if m.Spec.Driver != ocs.DriverHTTP {
		t.Fatalf("expected driver http, got %q", m.Spec.Driver)
	}
	if m.Spec.Reversibility != ocs.ReversibilityReversible {
		t.Fatalf("expected reversibility reversible, got %q", m.Spec.Reversibility)
	}
	if m.Spec.CredentialRef != "secret://discord/bot_token" {
		t.Fatalf("unexpected credentialRef: %q", m.Spec.CredentialRef)
	}
	envName, err := runner.SecretRefToEnvVar(m.Spec.CredentialRef)
	if err != nil || envName != "SAGAD_SECRET_DISCORD_BOT_TOKEN" {
		t.Fatalf("expected SAGAD_SECRET_DISCORD_BOT_TOKEN, got %q err=%v", envName, err)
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
	if m.Spec.DriftCheck == nil || m.Spec.DriftCheck.Mode != "strict_cas" || strings.TrimSpace(m.Spec.DriftCheck.Expression) == "" {
		t.Fatalf("expected strict_cas driftCheck with non-empty expression: %+v", m.Spec.DriftCheck)
	}
	if m.Spec.Audit == nil || !slices.Contains(m.Spec.Audit.RedactFields, "$.headers.Authorization") {
		t.Fatalf("expected $.headers.Authorization in audit.redactFields: %+v", m.Spec.Audit)
	}
}

func TestStrictWireShapeMockForDiscord(t *testing.T) {
	srv, st := newStrictDiscordMock(t, testDiscordBotToken, testDiscordGuildID, testDiscordUserID, []string{testDiscordBaseRole}, false)
	defer srv.Close()

	memberPath := "/api/v10/guilds/" + testDiscordGuildID + "/members/" + testDiscordUserID
	rolePath := memberPath + "/roles/" + testDiscordRoleID
	botAuth := "Bot " + testDiscordBotToken

	cases := []struct {
		name       string
		method     string
		path       string
		auth       string
		wantStatus int
	}{
		{"missing_auth_401", http.MethodGet, memberPath, "", http.StatusUnauthorized},
		{"bearer_scheme_rejected_401", http.MethodGet, memberPath, "Bearer " + testDiscordBotToken, http.StatusUnauthorized},
		{"wrong_token_401", http.MethodGet, memberPath, "Bot wrong_token", http.StatusUnauthorized},
		{"unexpected_query_400", http.MethodGet, memberPath + "?extra=1", botAuth, http.StatusBadRequest},
		{"non_snowflake_role_400", http.MethodPut, memberPath + "/roles/not-a-snowflake", botAuth, http.StatusBadRequest},
		{"missing_api_prefix_404", http.MethodGet, "/guilds/" + testDiscordGuildID + "/members/" + testDiscordUserID, botAuth, http.StatusNotFound},
		{"unknown_member_404", http.MethodGet, "/api/v10/guilds/" + testDiscordGuildID + "/members/999999999999999999", botAuth, http.StatusNotFound},
		{"empty_role_segment_404", http.MethodPut, memberPath + "/roles/", botAuth, http.StatusNotFound},
		{"nested_role_path_404", http.MethodPut, rolePath + "/extra", botAuth, http.StatusNotFound},
		{"post_member_405", http.MethodPost, memberPath, botAuth, http.StatusMethodNotAllowed},
		{"delete_member_405", http.MethodDelete, memberPath, botAuth, http.StatusMethodNotAllowed},
		{"get_role_405", http.MethodGet, rolePath, botAuth, http.StatusMethodNotAllowed},
		{"post_role_405", http.MethodPost, rolePath, botAuth, http.StatusMethodNotAllowed},
		{"get_member_200", http.MethodGet, memberPath, botAuth, http.StatusOK},
		{"put_role_204", http.MethodPut, rolePath, botAuth, http.StatusNoContent},
		{"delete_role_204", http.MethodDelete, rolePath, botAuth, http.StatusNoContent},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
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

	wantRoles := []string{testDiscordBaseRole}
	if got := st.snapshotRoles(); !reflect.DeepEqual(got, wantRoles) {
		t.Fatalf("expected roles restored to %v, got %v", wantRoles, got)
	}
}

func TestDiscordManifestRollbackAndDriftCAS(t *testing.T) {
	t.Setenv("SAGAD_SECRET_DISCORD_BOT_TOKEN", testDiscordBotToken)

	input := map[string]any{
		"guild_id": testDiscordGuildID,
		"user_id":  testDiscordUserID,
		"role_id":  testDiscordRoleID,
	}
	memberPath := "/api/v10/guilds/" + testDiscordGuildID + "/members/" + testDiscordUserID
	rolePath := memberPath + "/roles/" + testDiscordRoleID
	wantAuth := "Bot " + testDiscordBotToken

	t.Run("roundtrip_restores_prior_state", func(t *testing.T) {
		srv, st := newStrictDiscordMock(t, testDiscordBotToken, testDiscordGuildID, testDiscordUserID, []string{testDiscordBaseRole}, false)
		defer srv.Close()

		manifest, _, _, exec := newDiscordTestRuntime(t, srv.URL, testDiscordBotToken)
		ctx := context.Background()
		runID := "discord_roundtrip_1"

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
		wantAfterForward := []string{testDiscordBaseRole, testDiscordRoleID}
		if got := st.snapshotRoles(); !reflect.DeepEqual(got, wantAfterForward) {
			t.Fatalf("after forward: got roles %v, want %v", got, wantAfterForward)
		}

		rb, err := exec.RollbackRun(ctx, runID, "verifier", "restore guild member roles")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
			t.Fatalf("expected COMPENSATED with dlq=0, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		wantRestored := []string{testDiscordBaseRole}
		if got := st.snapshotRoles(); !reflect.DeepEqual(got, wantRestored) {
			t.Fatalf("after rollback: got roles %v, want %v", got, wantRestored)
		}

		reqs := st.snapshotRequests()
		wantSeq := []recordedDiscordReq{
			{Method: http.MethodGet, Path: memberPath, Auth: wantAuth},
			{Method: http.MethodPut, Path: rolePath, Auth: wantAuth},
			{Method: http.MethodGet, Path: memberPath, Auth: wantAuth},
			{Method: http.MethodDelete, Path: rolePath, Auth: wantAuth},
		}
		if !reflect.DeepEqual(reqs, wantSeq) {
			t.Fatalf("unexpected wire request sequence:\ngot:  %+v\nwant: %+v", reqs, wantSeq)
		}
	})

	t.Run("client_retry_dedup", func(t *testing.T) {
		srv, st := newStrictDiscordMock(t, testDiscordBotToken, testDiscordGuildID, testDiscordUserID, []string{testDiscordBaseRole}, false)
		defer srv.Close()

		manifest, _, _, exec := newDiscordTestRuntime(t, srv.URL, testDiscordBotToken)
		ctx := context.Background()
		runID := "discord_dedup_1"
		callKey := "discord_call_key_1"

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
		if r2.StepSeq != r1.StepSeq {
			t.Fatalf("expected deduplicated step_seq %d, got %d", r1.StepSeq, r2.StepSeq)
		}
		if puts := st.countMethod(http.MethodPut); puts != 1 {
			t.Fatalf("expected 1 PUT on wire after retry, got %d", puts)
		}
	})

	t.Run("strict_cas_drift_routes_to_dlq", func(t *testing.T) {
		srv, st := newStrictDiscordMock(t, testDiscordBotToken, testDiscordGuildID, testDiscordUserID, []string{testDiscordBaseRole}, false)
		defer srv.Close()

		manifest, store, _, exec := newDiscordTestRuntime(t, srv.URL, testDiscordBotToken)
		ctx := context.Background()
		runID := "discord_drift_1"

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

		// Simulate out-of-band external removal of the role before compensation runs.
		st.setRoles([]string{testDiscordBaseRole})

		rb, err := exec.RollbackRun(ctx, runID, "verifier", "drift detection rollback")
		if err != nil {
			t.Fatalf("RollbackRun: %v", err)
		}
		if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount != 1 {
			t.Fatalf("expected PARTIALLY_COMPENSATED with dlq=1, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
		if deletes := st.countMethod(http.MethodDelete); deletes != 0 {
			t.Fatalf("expected 0 DELETE requests after drift detected, got %d", deletes)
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
		if dlqEntries[0].Reason != "drift_detected" {
			t.Fatalf("expected DLQ reason drift_detected, got %q", dlqEntries[0].Reason)
		}
	})

	t.Run("verify_run_happy_dedup_timeout_pass", func(t *testing.T) {
		srv, st := newStrictDiscordMock(t, testDiscordBotToken, testDiscordGuildID, testDiscordUserID, []string{testDiscordBaseRole}, false)
		defer srv.Close()

		rep, err := Run(context.Background(), Options{
			Mode:         ModeManifest,
			ManifestPath: discordManifestPath(),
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
		// Phases 1-3 validate honest roundtrip, retry dedup, and timeout-to-UNKNOWN safety.
		// Phase 5 is not asserted here because Phase 3 routes the UNKNOWN non-create-resource
		// step to DLQ leaving the idempotent role present on the mock.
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
		srv, _ := newStrictDiscordMock(t, testDiscordBotToken, testDiscordGuildID, testDiscordUserID, []string{testDiscordBaseRole}, true)
		defer srv.Close()

		rep, err := Run(context.Background(), Options{
			Mode:         ModeManifest,
			ManifestPath: discordManifestPath(),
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

	t.Run("http_error_responses_fail_closed", func(t *testing.T) {
		srv, _ := newStrictDiscordMock(t, testDiscordBotToken, testDiscordGuildID, testDiscordUserID, []string{testDiscordBaseRole}, false)
		defer srv.Close()

		manifest, _, r, _ := newDiscordTestRuntime(t, srv.URL, "wrong_token")
		_, err := r.RunPreflight(context.Background(), manifest, runner.TemplateContext{Input: input})
		if !errors.Is(err, runner.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied on 401, got %v", err)
		}

		manifest, _, r, _ = newDiscordTestRuntime(t, srv.URL, testDiscordBotToken)
		_, err = r.RunPreflight(context.Background(), manifest, runner.TemplateContext{
			Input: map[string]any{
				"guild_id": testDiscordGuildID,
				"user_id":  "999999999999999999",
				"role_id":  testDiscordRoleID,
			},
		})
		if !errors.Is(err, runner.ErrNonRetryable) {
			t.Fatalf("expected ErrNonRetryable on 404, got %v", err)
		}

		_, err = r.RunForward(context.Background(), manifest, runner.TemplateContext{
			Input: map[string]any{
				"guild_id": testDiscordGuildID,
				"user_id":  testDiscordUserID,
				"role_id":  "not-a-snowflake",
			},
		})
		if !errors.Is(err, runner.ErrDefiniteRejection) {
			t.Fatalf("expected ErrDefiniteRejection on 400, got %v", err)
		}
	})
}

