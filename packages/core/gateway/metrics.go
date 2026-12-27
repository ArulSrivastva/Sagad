package gateway

import (
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Metrics is a lightweight, zero-dependency Prometheus text-format registry
// exposing core Sagad operational counters and step duration histograms.
type Metrics struct {
	mu            sync.Mutex
	stepsTotal    map[string]uint64
	rollbacks     map[string]uint64
	dlqEntries    map[string]uint64
	reconciles    map[string]uint64
	durationSum   float64
	durationCount uint64
}

// NewMetrics constructs an empty Metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{
		stepsTotal: make(map[string]uint64),
		rollbacks:  make(map[string]uint64),
		dlqEntries: make(map[string]uint64),
		reconciles: make(map[string]uint64),
	}
}

// RecordStep increments sagad_steps_total{tool,state} and records step duration.
func (m *Metrics) RecordStep(tool, state string, d time.Duration) {
	if m == nil {
		return
	}
	key := fmt.Sprintf("tool=%q,state=%q", tool, state)
	m.mu.Lock()
	m.stepsTotal[key]++
	if d > 0 {
		m.durationSum += d.Seconds()
		m.durationCount++
	}
	m.mu.Unlock()
}

// RecordRollback increments sagad_rollbacks_total{final_status}.
func (m *Metrics) RecordRollback(finalStatus string) {
	if m == nil {
		return
	}
	key := fmt.Sprintf("final_status=%q", finalStatus)
	m.mu.Lock()
	m.rollbacks[key]++
	m.mu.Unlock()
}

// RecordDLQ increments sagad_dlq_entries_total{reason}.
func (m *Metrics) RecordDLQ(reason string) {
	if m == nil {
		return
	}
	key := fmt.Sprintf("reason=%q", reason)
	m.mu.Lock()
	m.dlqEntries[key]++
	m.mu.Unlock()
}

// RecordReconcile increments sagad_unknown_reconciliations_total{outcome}.
func (m *Metrics) RecordReconcile(outcome string) {
	if m == nil {
		return
	}
	key := fmt.Sprintf("outcome=%q", outcome)
	m.mu.Lock()
	m.reconciles[key]++
	m.mu.Unlock()
}

// ServeHTTP renders Prometheus text exposition format (0.0.4) at /metrics.
func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	m.mu.Lock()
	defer m.mu.Unlock()

	writeCounter := func(name, help string, vals map[string]uint64) {
		_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", name, help, name)
		keys := make([]string, 0, len(vals))
		for k := range vals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			_, _ = fmt.Fprintf(w, "%s{%s} %d\n", name, k, vals[k])
		}
	}

	writeCounter("sagad_steps_total", "Total saga steps by tool and final state.", m.stepsTotal)
	writeCounter("sagad_rollbacks_total", "Total saga rollbacks by final status.", m.rollbacks)
	writeCounter("sagad_dlq_entries_total", "Total DLQ entries routed by reason.", m.dlqEntries)
	writeCounter("sagad_unknown_reconciliations_total", "Total UNKNOWN step reconciliations by outcome.", m.reconciles)
	_, _ = fmt.Fprintf(w, "# HELP sagad_step_duration_seconds Total step execution duration.\n# TYPE sagad_step_duration_seconds summary\nsagad_step_duration_seconds_sum %.6f\nsagad_step_duration_seconds_count %d\n", m.durationSum, m.durationCount)
}
