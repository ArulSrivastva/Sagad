package verify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// readTrace parses the trace file and returns the spans of each line, and the
// raw text for leak checks.
func readTrace(t *testing.T, path string) ([][]otlpSpan, string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	var runs [][]otlpSpan
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var req otlpRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			t.Fatal(err)
		}
		runs = append(runs, req.ResourceSpans[0].ScopeSpans[0].Spans)
	}
	return runs, string(raw)
}

// checkTree asserts one root, with every other span its child inside its time.
func checkTree(t *testing.T, spans []otlpSpan) {
	t.Helper()
	root := spans[0]
	if root.ParentSpanID != "" || len(root.TraceID) != 32 || len(root.SpanID) != 16 {
		t.Fatalf("bad root: %+v", root)
	}
	ids := map[string]bool{root.SpanID: true}
	for _, s := range spans[1:] {
		if s.ParentSpanID != root.SpanID || s.TraceID != root.TraceID || ids[s.SpanID] {
			t.Fatalf("bad linkage: %+v", s)
		}
		ids[s.SpanID] = true
		if s.StartTimeUnixNano < root.StartTimeUnixNano || s.EndTimeUnixNano > root.EndTimeUnixNano || s.EndTimeUnixNano < s.StartTimeUnixNano {
			t.Fatalf("%s is outside the root span", s.Name)
		}
	}
}

// events lists "span name:attribute values" for every event.
func events(spans []otlpSpan) string {
	var b strings.Builder
	for _, s := range spans {
		for _, e := range s.Events {
			b.WriteString(s.Name + ":" + e.Name)
			for _, a := range e.Attributes {
				b.WriteString(":" + a.Value.StringValue)
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

func writeTrace(t *testing.T, write func(*TraceWriter) error) ([][]otlpSpan, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "trace.jsonl")
	w, err := CreateTrace(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := write(w); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return readTrace(t, path)
}

func TestTraceVerifyRun(t *testing.T) {
	url, del := `"$SAGAD_FAULT_PROXY_URL/act"`, "curl -fsS -X DELETE "
	if runtime.GOOS == "windows" {
		url = "%SAGAD_FAULT_PROXY_URL%/act"
	}
	var count atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			count.Store(1)
		case http.MethodDelete:
			count.Store(0)
		}
		_, _ = io.WriteString(w, strconv.FormatInt(count.Load(), 10))
	}))
	defer srv.Close()
	secret := "sk_test_" + "traceleak0001"
	report, err := Run(context.Background(), Options{
		ProbeCmd:           "curl -fsS " + srv.URL,
		ActCmd:             "curl -fsS -H \"X-Demo: " + secret + "\" -X POST " + url,
		UndoCmd:            del + url,
		FaultProxyUpstream: srv.URL,
		Torture:            true,
	})
	if err != nil {
		t.Fatal(err)
	}
	runs, raw := writeTrace(t, func(w *TraceWriter) error { return w.WriteReport(report) })
	if len(runs) != 1 || len(runs[0]) != len(report.Phases)+1 {
		t.Fatalf("want a root and %d phase spans, got %d", len(report.Phases), len(runs[0]))
	}
	checkTree(t, runs[0])
	got := events(runs[0])
	for _, want := range []string{
		"CLIENT_RETRY_DEDUP:retry:client_replay",
		"IDEMPOTENT_UNDO_REPEAT:retry:undo_repeat",
		"MID_FORWARD_TIMEOUT_UNKNOWN:fault_injection:lost_forward_response:POST",
		"MIDFLIGHT_PERMISSION_REVOKE:fault_injection:revoked_undo_auth:DELETE",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing event %s in:\n%s", want, got)
		}
	}
	if strings.Contains(raw, secret) {
		t.Fatal("trace leaks a secret")
	}
}

func TestTraceScoreRunAndError(t *testing.T) {
	secret := "ghp_" + "traceleak00000001"
	report, err := RunScore(context.Background(), ScoreOptions{ProbeCmd: "echo 1", TaskCmd: "echo " + secret + " && exit 3"})
	if err != nil {
		t.Fatal(err)
	}
	runs, raw := writeTrace(t, func(w *TraceWriter) error {
		if err := w.WriteScore(report); err != nil {
			return err
		}
		return w.WriteError("sagactl.score", report.startedAt, io.ErrUnexpectedEOF)
	})
	checkTree(t, runs[0])
	var names []string
	for _, s := range runs[0] {
		names = append(names, s.Name+"="+strconv.Itoa(s.Status.Code))
	}
	if got := strings.Join(names, " "); got != "sagactl.score=1 BASELINE_PROBE=1 TASK=2 END_PROBE=1" {
		t.Fatalf("spans: %s", got)
	}
	if len(runs) != 2 || runs[1][0].Status.Code != 2 {
		t.Fatalf("error run: %+v", runs)
	}
	if strings.Contains(raw, secret) {
		t.Fatal("trace leaks a secret")
	}
}

func TestTraceDriverRetry(t *testing.T) {
	var log eventLog
	log.driverRetry("forward", 1)
	if e := log.events[0]; e.Name != "retry" || e.Attrs["attempt"] != "2" || e.Attrs["operation"] != "forward" {
		t.Fatalf("event: %+v", e)
	}
}
