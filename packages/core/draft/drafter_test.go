package draft

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
)

func TestDraftStampAndExecuteMCPDriver(t *testing.T) {
	var mu sync.Mutex
	issues := map[string]string{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "server/discover":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": "2026-07-28"},
			})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "issues.get", "description": "Read an issue"},
						{"name": "issues.create", "description": "Create an issue", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "title": map[string]any{"type": "string"}}}},
						{"name": "issues.archive", "description": "Archive an issue"},
					},
				},
			})
		case "tools/call":
			name, _ := req.Params["name"].(string)
			args, _ := req.Params["arguments"].(map[string]any)
			mu.Lock()
			defer mu.Unlock()
			switch name {
			case "issues.get":
				id, _ := args["id"].(string)
				state := issues[id]
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": map[string]any{"structuredContent": map[string]any{"id": id, "state": state}},
				})
			case "issues.create":
				id, _ := args["id"].(string)
				issues[id] = "open"
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": map[string]any{"structuredContent": map[string]any{"id": id, "state": "open"}},
				})
			case "issues.archive":
				id, _ := args["id"].(string)
				delete(issues, id)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": map[string]any{"structuredContent": map[string]any{"id": id, "archived": true}},
				})
			}
		}
	}))
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "drafts")
	results, err := DraftFromMCP(context.Background(), Options{
		MCPURL:       srv.URL,
		OutDir:       outDir,
		AllowPrivate: true,
	})
	if err != nil {
		t.Fatalf("DraftFromMCP: %v", err)
	}
	if len(results) != 1 || results[0].ToolName != "issues.create" {
		t.Fatalf("expected 1 drafted manifest for issues.create, got %+v", results)
	}
	if results[0].PreflightTool != "issues.get" || results[0].UndoTool != "issues.archive" {
		t.Fatalf("unexpected pairing: %+v", results[0])
	}

	manifestPath := results[0].OutputPath
	m, errs := ocs.ValidateFile(manifestPath)
	if len(errs) > 0 {
		t.Fatalf("drafted manifest failed validation: %v", errs)
	}

	// Unverified drafted write manifest must fail closed.
	if err := ocs.CheckManifestVerified(m); err == nil {
		t.Fatal("expected unverified drafted manifest to be rejected")
	}

	// Stamp manifest as verified.
	if _, err := ocs.StampManifestFile(manifestPath, time.Now()); err != nil {
		t.Fatalf("StampManifestFile: %v", err)
	}
	m2, errs := ocs.ValidateFile(manifestPath)
	if len(errs) > 0 {
		t.Fatalf("stamped manifest failed validation: %v", errs)
	}
	if err := ocs.CheckManifestVerified(m2); err != nil {
		t.Fatalf("expected stamped manifest to pass CheckManifestVerified: %v", err)
	}

	// Execute and compensate via MCPDriver.
	r := runner.NewRunner(runner.EnvSecretProvider{})
	r.RegisterDriver(ocs.DriverMCP, runner.NewMCPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	tc := runner.TemplateContext{
		Input: map[string]any{"id": "iss_1", "title": "test issue"},
		Tx:    runner.TxMeta{RunID: "run_mcp_1", StepID: "run_mcp_1:1", StepSeq: 1, ForwardIdempotencyKey: "fk", CompensateIdempotencyKey: "ck"},
	}
	fwd, err := r.RunForward(context.Background(), m2, tc)
	if err != nil {
		t.Fatalf("RunForward: %v", err)
	}
	if issues["iss_1"] != "open" {
		t.Fatalf("expected iss_1 to be open, got %q", issues["iss_1"])
	}
	tc.Forward = fwd.Extracted
	if _, err := r.RunCompensate(context.Background(), m2, tc); err != nil {
		t.Fatalf("RunCompensate: %v", err)
	}
	if _, exists := issues["iss_1"]; exists {
		t.Fatal("expected iss_1 to be archived/removed after compensation")
	}
}
