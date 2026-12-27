package watch

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

func TestWatchProxyNonBlockingAndCoverageReport(t *testing.T) {
	// Mock upstream handling GET reads, unverified MCP mutations, and verified REST mutations.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if hdr := r.Header.Get("Authorization"); hdr == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Upstream-Echo", "ok")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"method": r.Method,
			"path":   r.URL.Path,
			"body":   string(raw),
		})
	}))
	defer upstream.Close()

	dbPath := filepath.Join(t.TempDir(), "watch.db")
	store, err := OpenStore(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Build one verified manifest and one unverified manifest.
	verifiedYAML := `
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: stripe.balance.credit
  version: 0.1.0
  annotations:
    sagad.io/verification-status: verified
spec:
  driver: http
  reversibility: reversible
  inputSchema:
    type: object
    properties:
      id:
        type: string
  preflight:
    method: GET
    url: https://api.stripe.com/v1/customers/{{ .input.id }}/balance_transactions
    timeoutMs: 2000
  forward:
    method: POST
    url: https://api.stripe.com/v1/customers/{{ .input.id }}/balance_transactions
    timeoutMs: 2000
  compensate:
    method: POST
    url: https://api.stripe.com/v1/customers/{{ .input.id }}/balance_transactions
    timeoutMs: 2000
`
	mPath := filepath.Join(t.TempDir(), "verified.yaml")
	if err := os.WriteFile(mPath, []byte(verifiedYAML), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	hash, err := ocs.StampManifestFile(mPath, time.Now())
	if err != nil || hash == "" {
		t.Fatalf("StampManifestFile: %v", err)
	}
	verifiedManifest, errs := ocs.ValidateFile(mPath)
	if len(errs) > 0 {
		t.Fatalf("ValidateFile: %v", errs)
	}
	if err := ocs.CheckManifestVerified(verifiedManifest); err != nil {
		t.Fatalf("CheckManifestVerified: %v", err)
	}

	manifests := map[string]*ocs.Manifest{
		"stripe.balance.credit": verifiedManifest,
		"github.issue.create": {
			Metadata: ocs.Metadata{Name: "github.issue.create"},
			Spec: ocs.Spec{
				Driver:        ocs.DriverHTTP,
				Reversibility: ocs.ReversibilityReversible,
				Forward:       &ocs.Operation{Method: http.MethodPost, URL: "https://api.github.com/repos/a/b/issues"},
				Compensate:    &ocs.Operation{Method: http.MethodPatch, URL: "https://api.github.com/repos/a/b/issues/1"},
			},
		},
	}

	proxy, err := NewProxy(upstream.URL, store, manifests)
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	srv := httptest.NewServer(proxy)
	defer srv.Close()

	// 1. Read call (GET).
	req1, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/customers?token=secret_123", nil)
	req1.Header.Set("Authorization", "Bearer sk_test_secret_abc1234567890")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("GET through watch proxy failed: %v", err)
	}
	_ = resp1.Body.Close()

	// 2. Verified MCP write call.
	mcpVerified := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"stripe.balance.credit","arguments":{"customer_id":"cus_1"}}}`
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(mcpVerified))
	req2.Header.Set("Authorization", "Bearer tok_agent_1")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("verified POST failed: %v", err)
	}
	b2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if !strings.Contains(string(b2), "stripe.balance.credit") {
		t.Fatalf("expected transparent upstream response echo, got %q", string(b2))
	}

	// 3. Unverified MCP write call.
	mcpUnverified := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"github.issue.create","arguments":{}}}`
	req3, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(mcpUnverified))
	req3.Header.Set("Authorization", "Bearer tok_agent_1")
	resp3, _ := http.DefaultClient.Do(req3)
	_ = resp3.Body.Close()

	// 4. Completely uncovered REST write call (no manifest, no undo).
	req4, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/invoices/inv_99", nil)
	req4.Header.Set("Authorization", "Bearer sk_test_secret_abc1234567890")
	resp4, _ := http.DefaultClient.Do(req4)
	_ = resp4.Body.Close()

	if err := proxy.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	sum, err := store.Summarize(context.Background(), 24*time.Hour)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if sum.TotalCalls != 4 || sum.ReadCalls != 1 || sum.WriteCalls != 3 {
		t.Fatalf("unexpected call counts: %+v", sum)
	}
	if sum.VerifiedWriteCalls != 1 || sum.UnverifiedWriteCalls != 1 || sum.NoUndoWriteCalls != 1 {
		t.Fatalf("unexpected write coverage breakdown: %+v", sum)
	}
	if sum.WriteEndpointTotal != 3 || sum.WriteEndpointCovered != 1 {
		t.Fatalf("expected 1 of 3 write endpoints covered, got %+v", sum)
	}
	text := sum.FormatText()
	if !strings.Contains(text, "1 of 3 write endpoints covered") || !strings.Contains(text, "/v1/invoices/inv_99") {
		t.Fatalf("unexpected readiness report text:\n%s", text)
	}
	if strings.Contains(text, "sk_test_secret_abc1234567890") {
		t.Fatalf("raw token leaked in watch report:\n%s", text)
	}
}
