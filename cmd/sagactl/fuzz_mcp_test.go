package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type cliFuzzMock struct {
	mu       sync.Mutex
	state    int
	failUndo bool
}

func (m *cliFuzzMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     any            `json:"id"`
		Method string         `json:"method"`
		Params map[string]any `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	reply := func(result any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	replyErr := func(code int, msg string) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"error":   map[string]any{"code": code, "message": msg},
		})
	}
	switch req.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "cli-sess")
		reply(map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		reply(map[string]any{"tools": []any{map[string]any{
			"name": "widgets.create",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":  map[string]any{"type": "string"},
					"count": map[string]any{"type": "integer"},
				},
				"required": []any{"name"},
			},
			"_meta": map[string]any{
				"org.mcp.undo/v1alpha1": map[string]any{
					"undo":  map[string]any{"tool": "widgets.undo"},
					"probe": map[string]any{"tool": "widgets.probe"},
				},
			},
		}}})
	case "tools/call":
		name, _ := req.Params["name"].(string)
		args, _ := req.Params["arguments"].(map[string]any)
		m.mu.Lock()
		defer m.mu.Unlock()
		switch name {
		case "widgets.probe":
			reply(map[string]any{"content": []any{map[string]any{"type": "text", "text": strings.Repeat("x", m.state)}}})
		case "widgets.create":
			if v, ok := args["name"].(string); !ok || v == "" {
				replyErr(-32602, "name required")
				return
			}
			if raw, ok := args["count"]; ok && raw != nil {
				f, ok := raw.(float64)
				if !ok || f < 0 || f > 100 {
					replyErr(-32602, "invalid count")
					return
				}
			}
			m.state++
			reply(map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}})
		case "widgets.undo":
			if !m.failUndo {
				m.state--
			}
			reply(map[string]any{"content": []any{map[string]any{"type": "text", "text": "undo"}}})
		default:
			replyErr(-32601, "unknown tool")
		}
	default:
		replyErr(-32601, "unknown method")
	}
}

func TestFuzzMCPCommandPassesWithRollback(t *testing.T) {
	mock := &cliFuzzMock{}
	srv := httptest.NewServer(mock)
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{"fuzz", "--mcp-url", srv.URL, "--seed", "42", "--max-cases", "8", "--allow-private-network", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, `"all_passed": true`) || !strings.Contains(out, `"seed": 42`) {
		t.Fatalf("unexpected JSON report: %s", out)
	}
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.state != 0 {
		t.Fatalf("state = %d, want 0", mock.state)
	}
}

func TestFuzzMCPCommandFailsOnRollbackDrift(t *testing.T) {
	mock := &cliFuzzMock{failUndo: true}
	srv := httptest.NewServer(mock)
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{"fuzz", "--mcp-url", srv.URL, "--seed", "42", "--max-cases", "8", "--allow-private-network"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit=%d, want 1 stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "rollback_drift") || !strings.Contains(stdout.String(), "Result: FAIL") {
		t.Fatalf("expected failure details in output: %s", stdout.String())
	}
}

func TestFuzzMCPRejectsBadSeed(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"fuzz", "--mcp-url", "http://127.0.0.1:1/mcp", "--seed", "abc"}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "invalid --seed") {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
}
