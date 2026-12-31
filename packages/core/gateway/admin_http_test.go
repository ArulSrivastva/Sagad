package gateway_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

func setupAdminHTTPFixture(t *testing.T) (http.Handler, *ledger.SQLiteStore, []byte, string) {
	t.Helper()
	ctx := context.Background()
	signingKey := []byte("sagad-decision-card-test-key-32b!")
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "decision_card.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	rec, err := audit.NewChainRecorder(signingKey)
	if err != nil {
		t.Fatalf("NewChainRecorder: %v", err)
	}
	coord := saga.NewCoordinator(store, rec)
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	adminSrv := gateway.NewAdminServer(store, nil, gateSvc, signingKey)

	authCfg := gateway.AuthConfig{
		AgentToken: "tok_agent_only",
		OperatorTokens: map[string]string{
			"alice": "tok_op_alice",
			"bob":   "tok_op_bob",
		},
	}
	if err := authCfg.Validate(); err != nil {
		t.Fatalf("AuthConfig.Validate: %v", err)
	}

	const runID = "run-decision-card-1"
	now := time.Now().UTC()
	if err := store.WithTx(ctx, func(tx ledger.Tx) error {
		if err := tx.CreateRun(ctx, &ledger.Run{
			RunID:         runID,
			AgentID:       "agent-1",
			Status:        string(saga.RunAwaitingGate),
			Mode:          "live",
			PolicyVersion: "v1",
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			return err
		}
		// Step 1: waiting approval, containing XSS payload and secret that must be escaped & redacted.
		fakeSecret := "sk_" + "test_" + "supersecretvalue9999"
		if err := tx.CreateStep(ctx, &ledger.Step{
			ID:                       "step-card-1",
			RunID:                    runID,
			StepSeq:                  1,
			ToolName:                 "stripe.refund.create",
			Reversibility:            "IRREVERSIBLE",
			State:                    string(saga.StateAwaitingGate),
			ForwardIdempotencyKey:    "fwd-idem-card-1",
			CompensateIdempotencyKey: "comp-idem-card-1",
			InputJSON:                []byte(`{"note":"<script>alert('xss')</script>","token":"` + fakeSecret + `"}`),
			CreatedAt:                now,
			UpdatedAt:                now,
		}); err != nil {
			return err
		}
		if err := tx.SavePreSnapshot(ctx, &ledger.PreSnapshot{
			RunID:       runID,
			StepSeq:     1,
			PayloadJSON: []byte(`{"auth":"Bearer topsecretbearertoken123","html":"<img src=x onerror=alert(1)>"}`),
			CapturedAt:  now,
		}); err != nil {
			return err
		}
		// Step 2: waiting approval for rejection test.
		if err := tx.CreateStep(ctx, &ledger.Step{
			ID:                       "step-card-2",
			RunID:                    runID,
			StepSeq:                  2,
			ToolName:                 "stripe.refund.create",
			Reversibility:            "IRREVERSIBLE",
			State:                    string(saga.StateAwaitingGate),
			ForwardIdempotencyKey:    "fwd-idem-card-2",
			CompensateIdempotencyKey: "comp-idem-card-2",
			InputJSON:                []byte(`{"amount":5000}`),
			CreatedAt:                now,
			UpdatedAt:                now,
		}); err != nil {
			return err
		}
		// Unresolved DLQ item with secret in error detail.
		return tx.CreateDLQEntry(ctx, &ledger.DLQEntry{
			ID:          "dlq-card-1",
			RunID:       runID,
			StepSeq:     1,
			Reason:      "strict_cas_drift",
			ErrorDetail: "upstream mismatch with Bearer dlqsecretvalue7777 and <b>tag</b>",
			CreatedAt:   now,
		})
	}); err != nil {
		t.Fatalf("seed fixture: %v", err)
	}

	return gateway.NewAdminHTTPHandler(adminSrv, authCfg), store, signingKey, runID
}

var csrfInputRe = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

func fetchCardWithCSRF(t *testing.T, handler http.Handler, bearer string) (*httptest.ResponseRecorder, string, *http.Cookie) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9091/", nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var csrfCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "sagad_admin_csrf" {
			csrfCookie = c
		}
	}
	m := csrfInputRe.FindStringSubmatch(rec.Body.String())
	tok := ""
	if len(m) == 2 {
		tok = m[1]
	}
	return rec, tok, csrfCookie
}

func TestAdminHTTPDecisionCardAuthRedactionAndEscaping(t *testing.T) {
	handler, _, _, _ := setupAdminHTTPFixture(t)

	// 1. Unauthenticated -> 401.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9091/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 2. Agent token must be rejected with 403 on Admin HTTP listener.
	recAgent, _, _ := fetchCardWithCSRF(t, handler, "tok_agent_only")
	if recAgent.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for agent token on admin HTTP listener, got %d", recAgent.Code)
	}

	// 3. Operator token succeeds, escapes HTML, redacts secrets, and sets security headers.
	recAlice, tok, cookie := fetchCardWithCSRF(t, handler, "tok_op_alice")
	if recAlice.Code != http.StatusOK {
		t.Fatalf("expected 200 for operator alice, got %d: %s", recAlice.Code, recAlice.Body.String())
	}
	if tok == "" || cookie == nil || cookie.Value != tok || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected matching HttpOnly SameSite=Strict CSRF cookie & token; tok=%q cookie=%+v", tok, cookie)
	}
	if csp := recAlice.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("missing strict CSP header: %q", csp)
	}
	body := recAlice.Body.String()
	if !strings.Contains(body, "Operator: alice") {
		t.Fatalf("expected authenticated operator banner in HTML")
	}
	for _, forbidden := range []string{
		"<script>alert",
		"<img src=x",
		"<b>tag</b>",
		"sk_test_supersecretvalue9999",
		"topsecretbearertoken123",
		"dlqsecretvalue7777",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("rendered HTML leaked unescaped or unredacted content %q", forbidden)
		}
	}
	if !strings.Contains(body, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in scrubbed diff output")
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Fatalf("expected HTML-escaped script tag in output")
	}
}

func TestAdminHTTPDecisionCardCSRFAndSpoofGuards(t *testing.T) {
	handler, _, _, runID := setupAdminHTTPFixture(t)
	_, aliceTok, aliceCookie := fetchCardWithCSRF(t, handler, "tok_op_alice")

	postDecision := func(bearer, csrfForm string, cookie *http.Cookie, origin, spoofOp string) *httptest.ResponseRecorder {
		form := url.Values{
			"run_id":   {runID},
			"step_seq": {"1"},
			"reason":   {"test"},
		}
		if csrfForm != "" {
			form.Set("csrf_token", csrfForm)
		}
		if spoofOp != "" {
			form.Set("operator_id", spoofOp)
		}
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9091/decisions/steps/approve", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer "+bearer)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Missing CSRF token -> 403.
	if r := postDecision("tok_op_alice", "", aliceCookie, "", ""); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing csrf_token, got %d", r.Code)
	}
	// Missing CSRF cookie -> 403.
	if r := postDecision("tok_op_alice", aliceTok, nil, "", ""); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing csrf cookie, got %d", r.Code)
	}
	// Alice's CSRF token replayed by Bob -> 403 (bound to operator_id).
	if r := postDecision("tok_op_bob", aliceTok, aliceCookie, "", ""); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when bob uses alice's CSRF token, got %d", r.Code)
	}
	// Cross-origin Origin header -> 403.
	if r := postDecision("tok_op_alice", aliceTok, aliceCookie, "https://evil.example", ""); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d", r.Code)
	}
	// Spoofed operator_id in form -> 403.
	if r := postDecision("tok_op_alice", aliceTok, aliceCookie, "", "bob"); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on spoofed operator_id=bob by alice, got %d", r.Code)
	}
}

func TestAdminHTTPDecisionCardApproveRejectAuditAndDLQResolve(t *testing.T) {
	ctx := context.Background()
	handler, store, signingKey, runID := setupAdminHTTPFixture(t)

	// 1. Alice approves step 1 via HTML Decision Card.
	_, aliceTok, aliceCookie := fetchCardWithCSRF(t, handler, "tok_op_alice")
	approveForm := url.Values{
		"csrf_token": {aliceTok},
		"run_id":     {runID},
		"step_seq":   {"1"},
		"reason":     {"verified customer refund"},
	}
	reqApprove := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9091/decisions/steps/approve", strings.NewReader(approveForm.Encode()))
	reqApprove.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqApprove.Header.Set("Authorization", "Bearer tok_op_alice")
	reqApprove.AddCookie(aliceCookie)
	recApprove := httptest.NewRecorder()
	handler.ServeHTTP(recApprove, reqApprove)
	if recApprove.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on approve, got %d: %s", recApprove.Code, recApprove.Body.String())
	}

	// 2. Bob rejects step 2 via HTML Decision Card.
	_, bobTok, bobCookie := fetchCardWithCSRF(t, handler, "tok_op_bob")
	rejectForm := url.Values{
		"csrf_token": {bobTok},
		"run_id":     {runID},
		"step_seq":   {"2"},
		"reason":     {"duplicate refund"},
	}
	reqReject := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9091/decisions/steps/reject", strings.NewReader(rejectForm.Encode()))
	reqReject.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqReject.Header.Set("Authorization", "Bearer tok_op_bob")
	reqReject.AddCookie(bobCookie)
	recReject := httptest.NewRecorder()
	handler.ServeHTTP(recReject, reqReject)
	if recReject.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on reject, got %d: %s", recReject.Code, recReject.Body.String())
	}

	// 3. Verify server-verified operator_ids in audit_events and chain integrity.
	vr, err := audit.VerifyRun(ctx, store, signingKey, runID)
	if err != nil || !vr.Valid {
		t.Fatalf("audit.VerifyRun failed: valid=%v err=%v reason=%s", vr.Valid, err, vr.FailureReason)
	}
	var events []*ledger.AuditEvent
	if err := store.WithTx(ctx, func(tx ledger.Tx) error {
		var listErr error
		events, listErr = tx.ListAuditEvents(ctx, runID)
		return listErr
	}); err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	foundAliceApprove := false
	foundBobReject := false
	for _, ev := range events {
		payload := string(ev.PayloadJSON)
		if strings.Contains(payload, `"decision":"approve"`) && strings.Contains(payload, `"operator_id":"alice"`) {
			foundAliceApprove = true
		}
		if strings.Contains(payload, `"decision":"reject"`) && strings.Contains(payload, `"operator_id":"bob"`) {
			foundBobReject = true
		}
	}
	if !foundAliceApprove || !foundBobReject {
		t.Fatalf("expected approve(alice) and reject(bob) in audit_events; got alice=%v bob=%v events=%d", foundAliceApprove, foundBobReject, len(events))
	}

	// 4. Alice resolves the DLQ entry via Decision Card.
	dlqForm := url.Values{
		"csrf_token": {aliceTok},
		"dlq_id":     {"dlq-card-1"},
		"note":       {"reconciled manually"},
	}
	reqDLQ := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9091/decisions/dlq/resolve", strings.NewReader(dlqForm.Encode()))
	reqDLQ.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDLQ.Header.Set("Authorization", "Bearer tok_op_alice")
	reqDLQ.AddCookie(aliceCookie)
	recDLQ := httptest.NewRecorder()
	handler.ServeHTTP(recDLQ, reqDLQ)
	if recDLQ.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on DLQ resolve, got %d: %s", recDLQ.Code, recDLQ.Body.String())
	}
	var unresolved []*ledger.DLQEntry
	if err := store.WithTx(ctx, func(tx ledger.Tx) error {
		var listErr error
		unresolved, listErr = tx.ListDLQEntries(ctx, true)
		return listErr
	}); err != nil {
		t.Fatalf("ListDLQEntries: %v", err)
	}
	if len(unresolved) != 0 {
		t.Fatalf("expected 0 unresolved DLQ entries after resolve, got %d", len(unresolved))
	}
}
