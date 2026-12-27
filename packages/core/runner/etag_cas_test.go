package runner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

func TestHTTPDriverIfMatchETagCAS(t *testing.T) {
	var gotIfMatch string
	return412 := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"etag": "\"v1\"", "state": "open"})
			return
		}
		gotIfMatch = r.Header.Get("If-Match")
		if return412 {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	m := &ocs.Manifest{
		APIVersion: ocs.APIVersion,
		Kind:       ocs.Kind,
		Metadata:   ocs.Metadata{Name: "item.update", Version: "0.1.0"},
		Spec: ocs.Spec{
			Driver:        ocs.DriverHTTP,
			Reversibility: ocs.ReversibilityReversible,
			Preflight: &ocs.Operation{
				TimeoutMs: 5000,
				Method:    http.MethodGet,
				URL:       srv.URL + "/item",
				Extract:   map[string]string{"etag": "$.etag"},
			},
			Forward: &ocs.Operation{
				TimeoutMs: 5000,
				Method:    http.MethodPut,
				URL:       srv.URL + "/item",
			},
			Compensate: &ocs.Operation{
				TimeoutMs: 5000,
				Method:    http.MethodPut,
				URL:       srv.URL + "/item",
			},
			DriftCheck: &ocs.DriftCheck{
				Mode:          "strict_cas",
				ETagPath:      "etag",
				IfMatchHeader: "If-Match",
			},
		},
	}

	drv := NewHTTPDriver(HTTPDriverConfig{AllowPrivateNetwork: true})
	tc := TemplateContext{
		Input:     map[string]any{},
		Preflight: map[string]any{"etag": "\"v1\""},
	}
	if _, err := drv.ExecuteForward(context.Background(), ExecRequest{Manifest: m, Operation: m.Spec.Forward, Context: tc}); err != nil {
		t.Fatalf("ExecuteForward: %v", err)
	}
	if gotIfMatch != "\"v1\"" {
		t.Fatalf("expected If-Match \"v1\", got %q", gotIfMatch)
	}

	// Simulate concurrent modification returning HTTP 412 Precondition Failed.
	return412 = true
	_, err := drv.ExecuteForward(context.Background(), ExecRequest{Manifest: m, Operation: m.Spec.Forward, Context: tc})
	if !errors.Is(err, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected on HTTP 412, got %v", err)
	}
}
