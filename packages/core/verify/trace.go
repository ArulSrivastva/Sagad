package verify

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// TraceEvent is a retry or an injected fault seen during a run.
type TraceEvent struct {
	Name  string // "retry" or "fault_injection"
	At    time.Time
	Attrs map[string]string
}

// eventLog collects events from the verifier, the runner and the fault proxy.
// A nil log discards them.
type eventLog struct {
	mu     sync.Mutex
	events []TraceEvent
}

func (l *eventLog) driverRetry(operation string, attempt int) {
	l.add("retry", "kind", "driver_retry", "operation", operation, "attempt", strconv.Itoa(attempt+1))
}

func (l *eventLog) add(name string, kv ...string) {
	if l == nil {
		return
	}
	attrs := make(map[string]string, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		attrs[kv[i]] = kv[i+1]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, TraceEvent{Name: name, At: time.Now(), Attrs: attrs})
}

// TraceWriter writes runs as OTLP/JSON, one ExportTraceServiceRequest per line,
// which is the format of the OpenTelemetry Collector's file receiver. It uses
// no OpenTelemetry SDK. Every name and attribute value is passed through redact.
type TraceWriter struct {
	mu  sync.Mutex
	out io.WriteCloser
}

// CreateTrace creates or truncates the trace file at path.
func CreateTrace(path string) (*TraceWriter, error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create trace file: %w", err)
	}
	return &TraceWriter{out: f}, nil
}

// Close closes the trace file.
func (w *TraceWriter) Close() error { return w.out.Close() }

// WriteReport writes a verify run: a root span and one child per phase.
func (w *TraceWriter) WriteReport(r *Report) error {
	return w.write(run{
		name: "sagactl.verify", start: r.startedAt, end: r.endedAt, failed: !r.AllPassed,
		attrs: map[string]string{
			"sagad.tool": r.ToolName, "sagad.mode": string(r.Mode),
			"sagad.phases.passed": strconv.Itoa(r.Passed), "sagad.phases.failed": strconv.Itoa(r.Failed),
			"sagad.phases.unverified": strconv.Itoa(r.Unverified), "sagad.phases.skipped": strconv.Itoa(r.Skipped),
		},
		phases: r.Phases, events: r.events,
	})
}

// WriteScore writes a score run: a root span and one child per step.
func (w *TraceWriter) WriteScore(r *ScoreReport) error {
	return w.write(run{
		name: "sagactl.score", start: r.startedAt, end: r.endedAt, failed: !r.Passed,
		attrs: map[string]string{
			"sagad.task": r.Task, "sagad.score": strconv.Itoa(r.Score),
			"sagad.min_score": strconv.Itoa(r.MinScore), "sagad.summary": r.DirtySummary,
		},
		phases: r.steps,
	})
}

// WriteError writes a run that ended before it had a report.
func (w *TraceWriter) WriteError(command string, start time.Time, err error) error {
	return w.write(run{
		name: command, start: start, end: time.Now(), failed: true,
		attrs: map[string]string{"error.message": err.Error()},
	})
}

type run struct {
	name       string
	start, end time.Time
	failed     bool
	attrs      map[string]string
	phases     []PhaseResult
	events     []TraceEvent
}

type otlpValue struct {
	StringValue string `json:"stringValue"`
}

type otlpAttr struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

type otlpEvent struct {
	TimeUnixNano string     `json:"timeUnixNano"`
	Name         string     `json:"name"`
	Attributes   []otlpAttr `json:"attributes,omitempty"`
}

type otlpStatus struct {
	Code int `json:"code"` // 1 ok, 2 error
}

type otlpSpan struct {
	TraceID           string      `json:"traceId"`
	SpanID            string      `json:"spanId"`
	ParentSpanID      string      `json:"parentSpanId,omitempty"`
	Name              string      `json:"name"`
	Kind              int         `json:"kind"` // 1 internal
	StartTimeUnixNano string      `json:"startTimeUnixNano"`
	EndTimeUnixNano   string      `json:"endTimeUnixNano"`
	Attributes        []otlpAttr  `json:"attributes,omitempty"`
	Events            []otlpEvent `json:"events,omitempty"`
	Status            *otlpStatus `json:"status,omitempty"`
}

type otlpScopeSpans struct {
	Scope struct {
		Name string `json:"name"`
	} `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}

type otlpResourceSpans struct {
	Resource struct {
		Attributes []otlpAttr `json:"attributes"`
	} `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpRequest struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

func (w *TraceWriter) write(r run) error {
	traceID := randomHex(16)
	root := newSpan(traceID, "", r.name, r.start, r.end, r.attrs)
	root.Status = status(r.failed)
	spans := []otlpSpan{root}
	for _, p := range r.phases {
		start, end := p.startedAt, p.endedAt
		if start.IsZero() { // listed as skipped without being run
			start, end = r.end, r.end
		}
		attrs := map[string]string{"sagad.phase.status": string(p.Status)}
		if p.EffectClass != "" {
			attrs["sagad.phase.effect_class"] = string(p.EffectClass)
		}
		if p.Detail != "" {
			attrs["sagad.phase.detail"] = p.Detail
		}
		s := newSpan(traceID, root.SpanID, string(p.Phase), start, end, attrs)
		switch p.Status {
		case StatusPass:
			s.Status = status(false)
		case StatusFail, StatusUnverified:
			s.Status = status(true)
		}
		spans = append(spans, s)
	}
	// An event belongs to the phase it happened in, otherwise to the root.
	for _, e := range r.events {
		at := 0
		for i, p := range r.phases {
			if !p.startedAt.IsZero() && !e.At.Before(p.startedAt) && !e.At.After(p.endedAt) {
				at = i + 1
				break
			}
		}
		spans[at].Events = append(spans[at].Events, otlpEvent{
			TimeUnixNano: nanos(e.At), Name: redact.Scrub(e.Name), Attributes: attributes(e.Attrs),
		})
	}

	scope := otlpScopeSpans{Spans: spans}
	scope.Scope.Name = "github.com/ArulSrivastva/Sagad/packages/core/verify"
	resource := otlpResourceSpans{ScopeSpans: []otlpScopeSpans{scope}}
	resource.Resource.Attributes = attributes(map[string]string{"service.name": "sagactl"})
	line, err := json.Marshal(otlpRequest{ResourceSpans: []otlpResourceSpans{resource}})
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = w.out.Write(append(line, '\n'))
	return err
}

func newSpan(traceID, parent, name string, start, end time.Time, attrs map[string]string) otlpSpan {
	return otlpSpan{
		TraceID: traceID, SpanID: randomHex(8), ParentSpanID: parent,
		Name: redact.Scrub(name), Kind: 1,
		StartTimeUnixNano: nanos(start), EndTimeUnixNano: nanos(end),
		Attributes: attributes(attrs),
	}
}

func attributes(m map[string]string) []otlpAttr {
	out := make([]otlpAttr, 0, len(m))
	for k, v := range m {
		out = append(out, otlpAttr{Key: k, Value: otlpValue{StringValue: redact.Scrub(v)}})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func status(failed bool) *otlpStatus {
	if failed {
		return &otlpStatus{Code: 2}
	}
	return &otlpStatus{Code: 1}
}

func nanos(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return hex.EncodeToString(b)
}
