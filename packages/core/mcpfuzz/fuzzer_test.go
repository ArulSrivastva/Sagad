package mcpfuzz

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type mockMCP struct {
	mu       sync.Mutex
	state    int
	failUndo bool
	noPair   bool
	calls    []string
}

type rpcReq struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params"`
}

func (m *mockMCP) writeJSON(w http.ResponseWriter, id any, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (m *mockMCP) writeError(w http.ResponseWriter, id any, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": msg},
	})
}

func (m *mockMCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpcReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	switch req.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "sess-fuzz")
		m.writeJSON(w, req.ID, map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "mock-mcp", "version": "1.0"},
		})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		createTool := map[string]any{
			"name":        "widgets.create",
			"description": "Create a widget",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":  map[string]any{"type": "string"},
					"count": map[string]any{"type": "integer"},
				},
				"required": []any{"name"},
			},
			"annotations": map[string]any{"readOnlyHint": false},
			"_meta": map[string]any{
				"org.mcp.undo/v1alpha1": map[string]any{
					"undo":  map[string]any{"tool": "widgets.undo"},
					"probe": map[string]any{"tool": "widgets.probe"},
				},
			},
		}
		if m.noPair {
			delete(createTool, "_meta")
		}
		readTool := map[string]any{
			"name":        "widgets.read",
			"description": "Read widgets",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{"type": "string"},
				},
				"required": []any{"query"},
			},
			"annotations": map[string]any{"readOnlyHint": true},
		}
		m.writeJSON(w, req.ID, map[string]any{"tools": []any{createTool, readTool}})
	case "tools/call":
		name, _ := req.Params["name"].(string)
		args, _ := req.Params["arguments"].(map[string]any)
		m.mu.Lock()
		defer m.mu.Unlock()
		m.calls = append(m.calls, name)
		switch name {
		case "widgets.probe":
			m.writeJSON(w, req.ID, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": fmt.Sprintf("state=%d", m.state)}},
			})
		case "widgets.create":
			if !validWidgetArgs(args) {
				m.writeError(w, req.ID, -32602, "invalid widget arguments")
				return
			}
			m.state++
			m.writeJSON(w, req.ID, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "created"}},
			})
		case "widgets.undo":
			if !m.failUndo {
				m.state--
			}
			m.writeJSON(w, req.ID, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "undone"}},
			})
		case "widgets.read":
			m.writeJSON(w, req.ID, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "widgets"}},
			})
		default:
			m.writeError(w, req.ID, -32601, "unknown tool")
		}
	default:
		m.writeError(w, req.ID, -32601, "unknown method")
	}
}

func validWidgetArgs(args map[string]any) bool {
	nameVal, ok := args["name"].(string)
	if !ok || nameVal == "" {
		return false
	}
	if rawCount, exists := args["count"]; exists && rawCount != nil {
		count, ok := rawCount.(float64)
		if !ok || count < 0 || count > 100 || count != float64(int64(count)) {
			return false
		}
	}
	return true
}

func TestRunDeterministicBoundedAndRollsBack(t *testing.T) {
	mock := &mockMCP{}
	srv := httptest.NewServer(mock)
	defer srv.Close()

	opts := Options{MCPURL: srv.URL + "/mcp", Seed: 7, MaxCases: 20, AllowPrivate: true}
	first, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("first run failed: %v", err)
	}
	second, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("second run failed: %v", err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("same seed did not reproduce the same report")
	}
	if first.Total == 0 || first.Total > 20 {
		t.Fatalf("total = %d, want 1..20", first.Total)
	}
	if !first.AllPassed || first.Failed != 0 {
		t.Fatalf("expected all cases to pass, got failed=%d (%s)", first.Failed, first.FormatTable())
	}

	outcomes := map[string]int{}
	for _, res := range first.Results {
		outcomes[res.Outcome]++
	}
	if outcomes["rejected"] == 0 {
		t.Fatalf("expected rejected invalid-input cases, got %+v", outcomes)
	}
	if outcomes["rolled_back"] == 0 {
		t.Fatalf("expected rolled-back successful mutations, got %+v", outcomes)
	}
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.state != 0 {
		t.Fatalf("mock state = %d, want baseline 0 after undo", mock.state)
	}
}

func TestRunDetectsRollbackDrift(t *testing.T) {
	mock := &mockMCP{failUndo: true}
	srv := httptest.NewServer(mock)
	defer srv.Close()

	report, err := Run(context.Background(), Options{
		MCPURL: srv.URL + "/mcp", Seed: 3, MaxCases: 20, AllowPrivate: true,
	})
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if report.AllPassed {
		t.Fatalf("expected drift to fail the run")
	}
	found := false
	for _, res := range report.Results {
		if res.Outcome == "rollback_drift" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected a rollback_drift result, got %+v", report.Results)
	}
	if table := report.FormatTable(); !strings.Contains(table, "rollback_drift") || !strings.Contains(table, "case=") {
		t.Fatalf("failure report missing useful details: %s", table)
	}
}

func TestRunFailsUnpairedMutatingTool(t *testing.T) {
	mock := &mockMCP{noPair: true}
	srv := httptest.NewServer(mock)
	defer srv.Close()

	report, err := Run(context.Background(), Options{
		MCPURL: srv.URL + "/mcp", Seed: 5, MaxCases: 20, AllowPrivate: true, ActionTool: "widgets.create",
	})
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if report.AllPassed {
		t.Fatalf("expected unpaired successful mutation to fail the run")
	}
	found := false
	for _, res := range report.Results {
		if res.Outcome == "no_rollback_pair" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected no_rollback_pair result, got %+v", report.Results)
	}
}

func TestRunRejectsInvalidAndOversizedCases(t *testing.T) {
	mock := &mockMCP{}
	srv := httptest.NewServer(mock)
	defer srv.Close()

	report, err := Run(context.Background(), Options{
		MCPURL: srv.URL + "/mcp", Seed: 11, MaxCases: 100, AllowPrivate: true, ActionTool: "widgets.create",
	})
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	kinds := map[string]bool{}
	for _, c := range report.Cases {
		kinds[c.Kind] = true
	}
	for _, want := range []string{"empty_string", "oversized_number", "unicode", "missing_required", "missing_optional"} {
		if !kinds[want] {
			t.Fatalf("expected generated case kind %q, got %+v", want, kinds)
		}
	}
}

func TestRunFailsOnTransportError(t *testing.T) {
	srv := httptest.NewServer(&mockMCP{})
	url := srv.URL + "/mcp"
	srv.Close()
	if _, err := Run(context.Background(), Options{MCPURL: url, Seed: 1, MaxCases: 5, AllowPrivate: true}); err == nil {
		t.Fatalf("expected handshake error against closed server")
	}
}

func TestGenerateCasesDeterministicKindsAndLimit(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"name":  map[string]any{"type": "string"},
			"count": map[string]any{"type": "integer"},
			"tags":  map[string]any{"type": "array"},
			"flag":  map[string]any{"type": "boolean"},
		},
		"required": []any{"name"},
	}
	a := GenerateCases(schema, "demo.tool", 42, 100)
	b := GenerateCases(schema, "demo.tool", 42, 100)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("same seed produced different case lists")
	}
	kinds := map[string]bool{}
	seen := map[string]bool{}
	for _, c := range a {
		kinds[c.Kind] = true
		key := c.Kind + ":" + c.Field
		if seen[key] {
			t.Fatalf("duplicate case %s", key)
		}
		seen[key] = true
	}
	for _, want := range []string{"empty_string", "unicode", "oversized_string", "oversized_number", "negative_number", "wrong_type", "missing_required", "missing_optional", "extra_unknown_field"} {
		if !kinds[want] {
			t.Fatalf("missing case kind %q", want)
		}
	}
	limited := GenerateCases(schema, "demo.tool", 42, 5)
	if len(limited) != 5 {
		t.Fatalf("limit not enforced: got %d", len(limited))
	}
	if zero := GenerateCases(schema, "demo.tool", 42, 0); len(zero) != 0 {
		t.Fatalf("zero limit should produce no cases")
	}
}

func TestNewClientBlocksPrivateTargetsByDefault(t *testing.T) {
	if _, err := NewClient(ClientOptions{URL: "http://127.0.0.1:8080/mcp"}); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected loopback block, got %v", err)
	}
	if _, err := NewClient(ClientOptions{URL: "http://localhost:8080/mcp"}); err == nil {
		t.Fatalf("expected localhost block")
	}
	if _, err := NewClient(ClientOptions{URL: "http://127.0.0.1:8080/mcp", AllowPrivate: true}); err != nil {
		t.Fatalf("allow-private should accept loopback: %v", err)
	}
}

func TestRunMaxCasesBound(t *testing.T) {
	if _, err := Run(context.Background(), Options{MCPURL: "http://127.0.0.1:1/mcp", MaxCases: MaxCasesLimit + 1, AllowPrivate: true}); err == nil || !strings.Contains(err.Error(), "max-cases") {
		t.Fatalf("expected max-cases bound error, got %v", err)
	}
}
