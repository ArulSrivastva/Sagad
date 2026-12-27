package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMetricsPrometheusExposition(t *testing.T) {
	m := NewMetrics()
	m.RecordStep("stripe.customer_balance.credit", "COMMITTED", 250*time.Millisecond)
	m.RecordRollback("COMPENSATED")
	m.RecordDLQ("drift_detected")
	m.RecordReconcile("COMMITTED")

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`sagad_steps_total{tool="stripe.customer_balance.credit",state="COMMITTED"} 1`,
		`sagad_rollbacks_total{final_status="COMPENSATED"} 1`,
		`sagad_dlq_entries_total{reason="drift_detected"} 1`,
		`sagad_unknown_reconciliations_total{outcome="COMMITTED"} 1`,
		`sagad_step_duration_seconds_count 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in output:\n%s", want, body)
		}
	}

	// Non-/metrics path returns 404.
	badReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	badRec := httptest.NewRecorder()
	m.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /healthz, got %d", badRec.Code)
	}
}
