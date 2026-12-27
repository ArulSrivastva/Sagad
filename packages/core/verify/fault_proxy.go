package verify

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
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
}

func newFaultProxy(targetURL string) (*faultProxy, error) {
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	fp := &faultProxy{
		target: parsed,
		client: &http.Client{},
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
	outReq.Host = fp.target.Host

	isMutating := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete
	isComp := isMutating && (strings.Contains(string(body), "original_balance_txn_id") || strings.Contains(string(body), "rollback:"))
	if isComp && fp.revokeNextCompAuth.CompareAndSwap(true, false) {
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
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	// Fault injection: drop response AFTER target committed the mutation.
	if isMutating && !isComp && fp.dropNextForward.Load() {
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
