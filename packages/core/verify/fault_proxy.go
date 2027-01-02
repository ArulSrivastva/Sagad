package verify

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// faultProxy forwards HTTP traffic to a sandbox target while deterministically
// injecting post-dispatch connection drops for timeout/crash verification.
type faultProxy struct {
	target             *url.URL
	server             *httptest.Server
	dropNextForward    atomic.Bool
	dropNextComp       atomic.Bool
	revokeNextCompAuth atomic.Bool
	forwardsObserved   atomic.Int64
	compsObserved      atomic.Int64
	client             *http.Client
	events             *eventLog

	// probing is set by script mode while a probe uses the proxy: its requests
	// are neither counted nor faulted.
	probing atomic.Bool
	// undoing is set by a chain, which knows when it rolls back. The single tool
	// phases leave it nil and the proxy goes by the body.
	undoing *atomic.Bool
	// Script mode: answer a committed forward with 504 instead of dropping the
	// connection, and keep undo auth revoked until the flag is cleared.
	gatewayTimeout    bool
	revokeUndoAuth    atomic.Bool
	revocationsServed atomic.Int64

	// lost is the last answer dropped by dropNextForward.
	lost atomic.Pointer[lostAnswer]
}

type lostAnswer struct {
	status int
	body   []byte
}

// newFaultProxy applies configure before the server starts, so handlers never
// race with setup.
func newFaultProxy(targetURL string, configure ...func(*faultProxy)) (*faultProxy, error) {
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	fp := &faultProxy{
		target: parsed,
		client: &http.Client{},
	}
	for _, apply := range configure {
		apply(fp)
	}
	fp.server = httptest.NewServer(http.HandlerFunc(fp.handle))
	return fp, nil
}

func (fp *faultProxy) close() {
	if fp.server != nil {
		fp.server.Close()
	}
}

func (fp *faultProxy) url() string {
	return fp.server.URL
}

func (fp *faultProxy) injected(fault, method string) {
	fp.events.add("fault_injection", "fault", fault, "http.request.method", method)
}

// isUndo tells an undo from a forward. The markers in the body are those of the
// Stripe manifests: an undo of GitHub, Linear or Slack has none of them.
func (fp *faultProxy) isUndo(body []byte) bool {
	if fp.undoing != nil {
		return fp.undoing.Load()
	}
	return strings.Contains(string(body), "original_balance_txn_id") || strings.Contains(string(body), "rollback:")
}

func (fp *faultProxy) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	outURL := *fp.target
	outURL.Path = r.URL.Path
	outURL.RawQuery = r.URL.RawQuery

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, "build upstream request failed", http.StatusBadGateway)
		return
	}
	outReq.Header = r.Header.Clone()
	outReq.Header.Del("Accept-Encoding") // the client below only unpacks gzip that it has asked for itself
	outReq.Host = fp.target.Host

	isMutating := !fp.probing.Load() && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete)
	isComp := isMutating && fp.isUndo(body)
	if isComp && fp.revokeUndoAuth.Load() {
		fp.injected("revoked_undo_auth", r.Method)
		fp.revocationsServed.Add(1)
		http.Error(w, "403 Forbidden: undo token lacks permission (UNDO_PERMISSION_DENIED)", http.StatusForbidden)
		return
	}
	if isComp && fp.revokeNextCompAuth.CompareAndSwap(true, false) {
		fp.injected("revoked_undo_auth", r.Method)
		http.Error(w, "403 Forbidden: undo token lacks permission (UNDO_PERMISSION_DENIED)", http.StatusForbidden)
		return
	}
	if isMutating {
		if isComp {
			fp.compsObserved.Add(1)
		} else {
			fp.forwardsObserved.Add(1)
		}
	}

	resp, err := fp.client.Do(outReq)
	if err != nil {
		http.Error(w, redact.Scrub(err.Error()), http.StatusBadGateway)
		return
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	// Fault injection: drop response AFTER target committed the mutation.
	if isMutating && !isComp && fp.dropNextForward.Load() {
		fp.lost.Store(&lostAnswer{status: resp.StatusCode, body: respBody})
		fp.injected("lost_forward_response", r.Method)
		if fp.gatewayTimeout {
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, hErr := hj.Hijack(); hErr == nil {
				_ = conn.Close()
				return
			}
		}
		w.WriteHeader(http.StatusGatewayTimeout)
		return
	}
	if isComp && fp.dropNextComp.CompareAndSwap(true, false) {
		fp.injected("lost_undo_response", r.Method)
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, hErr := hj.Hijack(); hErr == nil {
				_ = conn.Close()
				return
			}
		}
		w.WriteHeader(http.StatusGatewayTimeout)
		return
	}

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}
