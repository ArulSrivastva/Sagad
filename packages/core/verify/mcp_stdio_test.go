package verify_test

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

const mockVerifyStdioEnv = "SAGAD_VERIFY_MCP_STDIO_MOCK"

// TestVerifyMCPStdioMockHelper is a minimal local stdio MCP server
// (re-executing this test binary) with probe/act/undo tools over one
// balance value. No-op unless mockVerifyStdioEnv is set.
func TestVerifyMCPStdioMockHelper(t *testing.T) {
	if os.Getenv(mockVerifyStdioEnv) != "1" {
		return
	}
	state := 0
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	enc := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil || req.ID == nil {
			continue
		}
		result := map[string]any{}
		switch req.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": "2025-11-25",
				"capabilities":    map[string]any{},
				"serverInfo":      map[string]any{"name": "mock-stdio", "version": "1.0"},
			}
		case "tools/call":
			switch req.Params.Name {
			case "act":
				state = 100
			case "undo":
				state = 0
			}
			structured := map[string]any{"balance": state}
			raw, _ := json.Marshal(structured)
			result = map[string]any{
				"content":           []any{map[string]any{"type": "text", "text": string(raw)}},
				"structuredContent": structured,
			}
		}
		_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	os.Exit(0)
}

// TestVerifyMCPStdioCmdRoundtrip is the integration test for
// `sagactl verify --mcp-cmd`: a real spawned stdio mock MCP server
// must pass the happy-path roundtrip (S0 -> act -> S1 -> undo -> S2).
func TestVerifyMCPStdioCmdRoundtrip(t *testing.T) {
	report, err := verify.Run(context.Background(), verify.Options{
		MCPCmd:     os.Args[0] + " -test.run=TestVerifyMCPStdioMockHelper -test.v=false",
		MCPEnv:     []string{mockVerifyStdioEnv + "=1"},
		ActionTool: "act",
		UndoTool:   "undo",
		ProbeTool:  "probe",
		Input:      map[string]any{},
		Timeout:    10 * time.Second,
	})
	if err != nil {
		t.Fatalf("verify.Run stdio: %v", err)
	}
	if !report.AllPassed || report.Passed != 1 {
		t.Fatalf("expected happy-path PASS, got %+v", report.Phases)
	}
	if !strings.Contains(report.Phases[0].Detail, "MCP verified") {
		t.Fatalf("unexpected phase detail: %q", report.Phases[0].Detail)
	}
}

func TestVerifyMCPTransportSelection(t *testing.T) {
	if _, err := verify.Run(context.Background(), verify.Options{
		MCPURL: "http://127.0.0.1:1/mcp", MCPCmd: "true",
		ActionTool: "act", UndoTool: "undo",
	}); err == nil || !strings.Contains(err.Error(), "exactly one of --mcp-url or --mcp-cmd") {
		t.Fatalf("expected mutual-exclusion error, got %v", err)
	}
	if _, err := verify.Run(context.Background(), verify.Options{
		Mode: verify.ModeMCP, ActionTool: "act", UndoTool: "undo",
	}); err == nil || !strings.Contains(err.Error(), "exactly one of --mcp-url or --mcp-cmd") {
		t.Fatalf("expected missing-transport error, got %v", err)
	}
}
