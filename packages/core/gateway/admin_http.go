package gateway

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

const (
	adminCSRFCookieName  = "sagad_admin_csrf"
	adminCSRFTTL         = time.Hour
	adminMaxFormBytes    = 64 << 10
	adminDefaultRunLimit = 100
)

// AdminHTTPHandler serves the minimal built-in HTML Decision Card for pending
// approval gates and unresolved DLQ items on a dedicated opt-in Admin HTTP
// listener. It must never be mounted on the Agent MCP listener (:8080).
type AdminHTTPHandler struct {
	admin   AdminService
	auth    AuthConfig
	csrfKey []byte
	nowFn   func() time.Time
	mux     *http.ServeMux
}

// NewAdminHTTPHandler builds an authenticated, CSRF-protected Admin HTTP
// Decision Card handler wrapping admin.
func NewAdminHTTPHandler(admin AdminService, auth AuthConfig) http.Handler {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(fmt.Sprintf("gateway: failed to initialize CSRF key: %v", err))
	}
	h := &AdminHTTPHandler{
		admin:   admin,
		auth:    auth,
		csrfKey: key,
		nowFn:   func() time.Time { return time.Now().UTC() },
		mux:     http.NewServeMux(),
	}
	h.mux.HandleFunc("/", h.handleDashboard)
	h.mux.HandleFunc("/decisions", h.handleDashboard)
	h.mux.HandleFunc("/decisions/steps/approve", h.handleStepDecision(true))
	h.mux.HandleFunc("/decisions/steps/reject", h.handleStepDecision(false))
	h.mux.HandleFunc("/decisions/dlq/retry", h.handleDLQRetry)
	h.mux.HandleFunc("/decisions/dlq/resolve", h.handleDLQResolve)
	return auth.OperatorAuthMiddleware(h.mux)
}

type decisionGateItem struct {
	RunID           string
	RunStatus       string
	StepSeq         int32
	ToolName        string
	Reversibility   string
	State           string
	InputDiff       string
	PreSnapshotDiff string
	OutputDiff      string
}

type decisionDLQItem struct {
	ID              string
	RunID           string
	StepSeq         int32
	Reason          string
	ErrorDetail     string
	ToolName        string
	InputDiff       string
	PreSnapshotDiff string
}

type decisionPageData struct {
	OperatorID string
	CSRFToken  string
	Notice     string
	ErrorMsg   string
	Gates      []decisionGateItem
	DLQItems   []decisionDLQItem
}

var decisionCardTmpl = template.Must(template.New("decision_card").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sagad Admin Decision Card</title>
<style>
body { font-family: ui-sans-serif, system-ui, sans-serif; margin: 24px auto; max-width: 960px; padding: 0 16px; color: #111827; background: #f9fafb; }
header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #e5e7eb; padding-bottom: 12px; margin-bottom: 20px; }
.badge { background: #1f2937; color: #fff; padding: 4px 10px; border-radius: 6px; font-size: 13px; }
.card { background: #fff; border: 1px solid #d1d5db; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
.meta { font-size: 13px; color: #4b5563; margin-bottom: 8px; }
pre { background: #f3f4f6; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; word-break: break-word; }
.actions { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 12px; align-items: center; }
form.inline { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
input[type="text"] { padding: 6px 8px; border: 1px solid #9ca3af; border-radius: 4px; font-size: 13px; }
button { padding: 6px 12px; border: none; border-radius: 4px; cursor: pointer; font-weight: 600; font-size: 13px; }
button.approve { background: #059669; color: #fff; }
button.reject { background: #dc2626; color: #fff; }
button.secondary { background: #2563eb; color: #fff; }
.notice { background: #ecfdf5; border: 1px solid #10b981; color: #065f46; padding: 10px 12px; border-radius: 6px; margin-bottom: 16px; }
.err { background: #fef2f2; border: 1px solid #ef4444; color: #991b1b; padding: 10px 12px; border-radius: 6px; margin-bottom: 16px; }
.empty { color: #6b7280; font-style: italic; }
</style>
</head>
<body>
<header>
  <h1>Sagad Decision Card</h1>
  <span class="badge">Operator: {{.OperatorID}}</span>
</header>
{{if .Notice}}<div class="notice">{{.Notice}}</div>{{end}}
{{if .ErrorMsg}}<div class="err">{{.ErrorMsg}}</div>{{end}}

<section>
  <h2>Pending Approval Gates ({{len .Gates}})</h2>
  {{if not .Gates}}<p class="empty">No steps currently awaiting approval.</p>{{end}}
  {{range .Gates}}
  <div class="card">
    <div class="meta"><strong>Run:</strong> {{.RunID}} &middot; <strong>Step:</strong> #{{.StepSeq}} &middot; <strong>Tool:</strong> {{.ToolName}} &middot; <strong>Reversibility:</strong> {{.Reversibility}} &middot; <strong>State:</strong> {{.State}}</div>
    {{if .InputDiff}}<div><strong>Input (redacted):</strong><pre>{{.InputDiff}}</pre></div>{{end}}
    {{if .PreSnapshotDiff}}<div><strong>Pre-Snapshot (redacted):</strong><pre>{{.PreSnapshotDiff}}</pre></div>{{end}}
    {{if .OutputDiff}}<div><strong>Output (redacted):</strong><pre>{{.OutputDiff}}</pre></div>{{end}}
    <div class="actions">
      <form class="inline" method="POST" action="/decisions/steps/approve">
        <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
        <input type="hidden" name="run_id" value="{{.RunID}}">
        <input type="hidden" name="step_seq" value="{{.StepSeq}}">
        <input type="text" name="reason" placeholder="Approval reason" value="approved via decision card">
        <button class="approve" type="submit">Approve</button>
      </form>
      <form class="inline" method="POST" action="/decisions/steps/reject">
        <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
        <input type="hidden" name="run_id" value="{{.RunID}}">
        <input type="hidden" name="step_seq" value="{{.StepSeq}}">
        <input type="text" name="reason" placeholder="Rejection reason" value="rejected via decision card">
        <button class="reject" type="submit">Reject</button>
      </form>
    </div>
  </div>
  {{end}}
</section>

<section>
  <h2>Unresolved DLQ Items ({{len .DLQItems}})</h2>
  {{if not .DLQItems}}<p class="empty">No unresolved DLQ entries.</p>{{end}}
  {{range .DLQItems}}
  <div class="card">
    <div class="meta"><strong>DLQ ID:</strong> {{.ID}} &middot; <strong>Run:</strong> {{.RunID}} &middot; <strong>Step:</strong> #{{.StepSeq}}{{if .ToolName}} &middot; <strong>Tool:</strong> {{.ToolName}}{{end}} &middot; <strong>Reason:</strong> {{.Reason}}</div>
    {{if .ErrorDetail}}<div><strong>Error Detail (redacted):</strong><pre>{{.ErrorDetail}}</pre></div>{{end}}
    {{if .InputDiff}}<div><strong>Step Input (redacted):</strong><pre>{{.InputDiff}}</pre></div>{{end}}
    {{if .PreSnapshotDiff}}<div><strong>Pre-Snapshot (redacted):</strong><pre>{{.PreSnapshotDiff}}</pre></div>{{end}}
    <div class="actions">
      <form class="inline" method="POST" action="/decisions/dlq/retry">
        <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
        <input type="hidden" name="dlq_id" value="{{.ID}}">
        <label><input type="checkbox" name="ignore_drift" value="true"> Ignore drift</label>
        <button class="secondary" type="submit">Retry DLQ Step</button>
      </form>
      <form class="inline" method="POST" action="/decisions/dlq/resolve">
        <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
        <input type="hidden" name="dlq_id" value="{{.ID}}">
        <input type="text" name="note" placeholder="Resolution note" value="resolved via decision card">
        <button class="approve" type="submit">Resolve DLQ</button>
      </form>
    </div>
  </div>
  {{end}}
</section>
</body>
</html>`))

func setDecisionSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}

func formatRedactedDiff(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" || trimmed == "{}" {
		return ""
	}
	var buf bytes.Buffer
	if json.Valid([]byte(trimmed)) && json.Indent(&buf, []byte(trimmed), "", "  ") == nil {
		trimmed = buf.String()
	}
	return redact.Scrub(trimmed)
}

func (h *AdminHTTPHandler) signCSRF(operatorID string) (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	ts := strconv.FormatInt(h.nowFn().Unix(), 10)
	nonceHex := hex.EncodeToString(nonce[:])
	mac := h.computeCSRFMAC(operatorID, ts, nonceHex)
	return fmt.Sprintf("%s.%s.%s", ts, nonceHex, mac), nil
}

func (h *AdminHTTPHandler) computeCSRFMAC(operatorID, ts, nonceHex string) string {
	m := hmac.New(sha256.New, h.csrfKey)
	_, _ = m.Write([]byte(operatorID))
	_, _ = m.Write([]byte("|"))
	_, _ = m.Write([]byte(ts))
	_, _ = m.Write([]byte("|"))
	_, _ = m.Write([]byte(nonceHex))
	return hex.EncodeToString(m.Sum(nil))
}

func (h *AdminHTTPHandler) verifyCSRF(r *http.Request, operatorID, formToken string) bool {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	cookie, err := r.Cookie(adminCSRFCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" || strings.TrimSpace(formToken) == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(formToken)) != 1 {
		return false
	}
	parts := strings.Split(formToken, ".")
	if len(parts) != 3 {
		return false
	}
	tsInt, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	age := h.nowFn().Sub(time.Unix(tsInt, 0).UTC())
	if age < -time.Minute || age > adminCSRFTTL {
		return false
	}
	expected := h.computeCSRFMAC(operatorID, parts[0], parts[1])
	return subtle.ConstantTimeCompare([]byte(expected), []byte(parts[2])) == 1
}

func (h *AdminHTTPHandler) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/decisions" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	setDecisionSecurityHeaders(w)

	opID := OperatorIDFromContext(r.Context())
	csrfTok, err := h.signCSRF(opID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	//nolint:gosec // G124: Secure mirrors request TLS state so local non-TLS dev/tests still work.
	http.SetCookie(w, &http.Cookie{
		Name:     adminCSRFCookieName,
		Value:    csrfTok,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(adminCSRFTTL.Seconds()),
	})

	data := decisionPageData{
		OperatorID: opID,
		CSRFToken:  csrfTok,
		Notice:     strings.TrimSpace(r.URL.Query().Get("notice")),
		ErrorMsg:   strings.TrimSpace(r.URL.Query().Get("error")),
	}

	diffCache := make(map[string]*GetRunDiffResponse)
	if runsResp, listErr := h.admin.ListRuns(r.Context(), &ListRunsRequest{Limit: adminDefaultRunLimit}); listErr == nil && runsResp != nil {
		for _, run := range runsResp.Runs {
			diff, dErr := h.admin.GetRunDiff(r.Context(), &GetRunDiffRequest{RunID: run.RunID})
			if dErr != nil || diff == nil {
				continue
			}
			diffCache[run.RunID] = diff
			for _, st := range diff.Steps {
				if st.State == string(saga.StateAwaitingGate) {
					data.Gates = append(data.Gates, decisionGateItem{
						RunID:           run.RunID,
						RunStatus:       run.Status,
						StepSeq:         st.StepSeq,
						ToolName:        st.ToolName,
						Reversibility:   st.Reversibility,
						State:           st.State,
						InputDiff:       formatRedactedDiff(st.InputJSON),
						PreSnapshotDiff: formatRedactedDiff(st.PreSnapshotJSON),
						OutputDiff:      formatRedactedDiff(st.OutputJSON),
					})
				}
			}
		}
	}

	if dlqResp, dlqErr := h.admin.ListDLQ(r.Context(), &ListDLQRequest{UnresolvedOnly: true}); dlqErr == nil && dlqResp != nil {
		for _, e := range dlqResp.Entries {
			item := decisionDLQItem{
				ID:          e.ID,
				RunID:       e.RunID,
				StepSeq:     e.StepSeq,
				Reason:      redact.Scrub(e.Reason),
				ErrorDetail: redact.Scrub(e.ErrorDetail),
			}
			diff, ok := diffCache[e.RunID]
			if !ok {
				if fetched, dErr := h.admin.GetRunDiff(r.Context(), &GetRunDiffRequest{RunID: e.RunID}); dErr == nil {
					diff = fetched
					diffCache[e.RunID] = fetched
				}
			}
			if diff != nil {
				for _, st := range diff.Steps {
					if st.StepSeq == e.StepSeq {
						item.ToolName = st.ToolName
						item.InputDiff = formatRedactedDiff(st.InputJSON)
						item.PreSnapshotDiff = formatRedactedDiff(st.PreSnapshotJSON)
						break
					}
				}
			}
			data.DLQItems = append(data.DLQItems, item)
		}
	}

	var buf bytes.Buffer
	if err := decisionCardTmpl.Execute(&buf, data); err != nil {
		http.Error(w, "template render failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (h *AdminHTTPHandler) parseProtectedForm(w http.ResponseWriter, r *http.Request) (string, bool) {
	setDecisionSecurityHeaders(w)
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return "", false
	}
	r.Body = http.MaxBytesReader(w, r.Body, adminMaxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return "", false
	}
	opID := strings.TrimSpace(OperatorIDFromContext(r.Context()))
	if opID == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return "", false
	}
	if !h.verifyCSRF(r, opID, r.FormValue("csrf_token")) {
		http.Error(w, "forbidden: invalid or missing CSRF token", http.StatusForbidden)
		return "", false
	}
	// Reject any attempt to spoof a different operator_id in form input.
	if claimed := strings.TrimSpace(r.FormValue("operator_id")); claimed != "" && claimed != opID {
		http.Error(w, "forbidden: operator_id mismatch", http.StatusForbidden)
		return "", false
	}
	return opID, true
}

func (h *AdminHTTPHandler) handleStepDecision(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		opID, ok := h.parseProtectedForm(w, r)
		if !ok {
			return
		}
		runID := strings.TrimSpace(r.FormValue("run_id"))
		seqRaw := strings.TrimSpace(r.FormValue("step_seq"))
		seq64, err := strconv.ParseInt(seqRaw, 10, 32)
		if runID == "" || err != nil || seq64 <= 0 {
			http.Error(w, "invalid run_id or step_seq", http.StatusBadRequest)
			return
		}
		req := &StepDecisionRequest{
			RunID:      runID,
			StepSeq:    int32(seq64),
			OperatorID: opID,
			Reason:     strings.TrimSpace(r.FormValue("reason")),
		}
		var rpcErr error
		action := "rejected"
		if approve {
			action = "approved"
			_, rpcErr = h.admin.ApproveStep(r.Context(), req)
		} else {
			_, rpcErr = h.admin.RejectStep(r.Context(), req)
		}
		if rpcErr != nil {
			http.Error(w, redact.Scrub(rpcErr.Error()), http.StatusConflict)
			return
		}
		http.Redirect(w, r, "/?notice="+url.QueryEscape(fmt.Sprintf("Step #%d of run %s %s by %s", seq64, runID, action, opID)), http.StatusSeeOther)
	}
}

func (h *AdminHTTPHandler) handleDLQRetry(w http.ResponseWriter, r *http.Request) {
	opID, ok := h.parseProtectedForm(w, r)
	if !ok {
		return
	}
	dlqID := strings.TrimSpace(r.FormValue("dlq_id"))
	if dlqID == "" {
		http.Error(w, "invalid dlq_id", http.StatusBadRequest)
		return
	}
	ignoreDrift := r.FormValue("ignore_drift") == "true" || r.FormValue("ignore_drift") == "on"
	if _, err := h.admin.RetryDLQStep(r.Context(), &RetryDLQStepRequest{
		DLQID:       dlqID,
		IgnoreDrift: ignoreDrift,
		OperatorID:  opID,
	}); err != nil {
		http.Error(w, redact.Scrub(err.Error()), http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/?notice="+url.QueryEscape(fmt.Sprintf("DLQ item %s retried by %s", dlqID, opID)), http.StatusSeeOther)
}

func (h *AdminHTTPHandler) handleDLQResolve(w http.ResponseWriter, r *http.Request) {
	opID, ok := h.parseProtectedForm(w, r)
	if !ok {
		return
	}
	dlqID := strings.TrimSpace(r.FormValue("dlq_id"))
	if dlqID == "" {
		http.Error(w, "invalid dlq_id", http.StatusBadRequest)
		return
	}
	note := strings.TrimSpace(r.FormValue("note"))
	if note == "" {
		note = "resolved via decision card"
	}
	if _, err := h.admin.ResolveDLQEntry(r.Context(), &ResolveDLQEntryRequest{
		DLQID:      dlqID,
		Note:       note,
		OperatorID: opID,
	}); err != nil {
		http.Error(w, redact.Scrub(err.Error()), http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/?notice="+url.QueryEscape(fmt.Sprintf("DLQ item %s resolved by %s", dlqID, opID)), http.StatusSeeOther)
}
