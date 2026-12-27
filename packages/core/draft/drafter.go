// Package draft inspects an upstream MCP server's tools/list catalog and
// generates conservative, unverified OCS v0.1 manifests for human review and
// subsequent verification via `sagactl verify --stamp`.
package draft

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"gopkg.in/yaml.v3"
)

// MCPTool describes one tool entry returned by an upstream MCP server's tools/list.
type MCPTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
}

// DraftResult reports what manifests were generated for a target MCP server.
type DraftResult struct {
	ToolName      string `json:"tool_name"`
	Reversibility string `json:"reversibility"`
	PreflightTool string `json:"preflight_tool,omitempty"`
	UndoTool      string `json:"undo_tool,omitempty"`
	OutputPath    string `json:"output_path"`
}

// Options configures a drafting run.
type Options struct {
	MCPURL       string
	OutDir       string
	AllowPrivate bool
	HTTPClient   *http.Client
}

var (
	preflightTokens  = []string{"get", "read", "fetch", "list", "show", "lookup", "describe"}
	undoTokens       = []string{"delete", "archive", "close", "remove", "cancel", "revert", "undo"}
	highRiskKeywords = []string{"refund", "charge", "payout", "transfer", "email", "sms", "notify", "drop", "purge", "destroy"}
	delayedKeywords  = []string{"email", "sms", "notify", "send", "post", "publish"}
)

// ListUpstreamTools queries an upstream MCP server using MCP 2026-07-28 or
// legacy 2025-11-25 session handshake and returns its tools/list catalog.
func ListUpstreamTools(ctx context.Context, mcpURL string, allowPrivate bool, customClient *http.Client) ([]MCPTool, error) {
	client := customClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	_ = allowPrivate

	var sessionID string
	callRPC := func(method string, params any) (map[string]any, error) {
		payload := map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  method,
		}
		if params != nil {
			payload["params"] = params
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, mcpURL, bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("MCP-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", method)
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			sessionID = sid
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("draft: %s returned HTTP %d: %s", method, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var env struct {
			Result map[string]any `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return nil, fmt.Errorf("draft: decode %s response: %w", method, err)
		}
		if env.Error != nil {
			return nil, fmt.Errorf("draft: %s RPC error %d: %s", method, env.Error.Code, env.Error.Message)
		}
		return env.Result, nil
	}

	// Best-effort handshake: try 2026-07-28 server/discover, fall back to legacy initialize.
	if _, err := callRPC("server/discover", nil); err != nil {
		if _, initErr := callRPC("initialize", map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "sagactl-draft", "version": "0.1.0"},
		}); initErr != nil {
			return nil, fmt.Errorf("draft: upstream handshake failed (%v; %v)", err, initErr)
		}
	}

	res, err := callRPC("tools/list", nil)
	if err != nil {
		return nil, err
	}
	rawTools, err := json.Marshal(res["tools"])
	if err != nil {
		return nil, err
	}
	var tools []MCPTool
	if err := json.Unmarshal(rawTools, &tools); err != nil {
		return nil, fmt.Errorf("draft: parse tools list: %w", err)
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return tools, nil
}

// DraftFromMCP discovers upstream tools and writes unverified OCS v0.1 manifests to OutDir.
func DraftFromMCP(ctx context.Context, opts Options) ([]DraftResult, error) {
	if opts.MCPURL == "" {
		return nil, fmt.Errorf("draft: mcp URL is required")
	}
	if opts.OutDir == "" {
		return nil, fmt.Errorf("draft: output directory is required")
	}
	tools, err := ListUpstreamTools(ctx, opts.MCPURL, opts.AllowPrivate, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opts.OutDir, 0o750); err != nil {
		return nil, fmt.Errorf("draft: create output dir: %w", err)
	}

	byResource := make(map[string][]MCPTool)
	for _, t := range tools {
		res, _ := splitResourceAction(t.Name)
		byResource[res] = append(byResource[res], t)
	}

	var results []DraftResult
	for _, t := range tools {
		res, action := splitResourceAction(t.Name)
		if isPreflightAction(action) || isUndoAction(action) {
			continue
		}

		siblings := byResource[res]
		preflight := findSibling(siblings, isPreflightAction)
		undo := findSibling(siblings, isUndoAction)

		rev := classifyReversibility(t.Name, t.Description, undo != nil)
		manifest := buildManifest(opts.MCPURL, t, preflight, undo, rev)
		rawYAML, err := yaml.Marshal(manifest)
		if err != nil {
			return nil, fmt.Errorf("draft: marshal %s: %w", t.Name, err)
		}

		fileName := sanitizeFileName(t.Name) + ".yaml"
		outPath := filepath.Join(opts.OutDir, fileName)
		if err := os.WriteFile(outPath, rawYAML, 0o600); err != nil {
			return nil, fmt.Errorf("draft: write %s: %w", outPath, err)
		}

		dr := DraftResult{
			ToolName:      t.Name,
			Reversibility: string(rev),
			OutputPath:    outPath,
		}
		if preflight != nil {
			dr.PreflightTool = preflight.Name
		}
		if undo != nil {
			dr.UndoTool = undo.Name
		}
		results = append(results, dr)
	}
	return results, nil
}

func buildManifest(mcpURL string, tool MCPTool, preflight, undo *MCPTool, rev ocs.Reversibility) *ocs.Manifest {
	inputSchema := tool.InputSchema
	if len(inputSchema) == 0 {
		inputSchema = map[string]any{"type": "object", "properties": map[string]any{}}
	}

	m := &ocs.Manifest{
		APIVersion: ocs.APIVersion,
		Kind:       ocs.Kind,
		Metadata: ocs.Metadata{
			Name:        tool.Name,
			Version:     "0.1.0",
			Description: tool.Description,
			Annotations: map[string]string{
				ocs.AnnotationVerificationStatus: "unverified",
			},
		},
		Spec: ocs.Spec{
			Driver:        ocs.DriverMCP,
			Reversibility: rev,
			InputSchema:   inputSchema,
			Forward: &ocs.Operation{
				TimeoutMs: 10000,
				ServerURL: mcpURL,
				ToolName:  tool.Name,
			},
		},
	}

	if preflight != nil {
		m.Spec.Preflight = &ocs.Operation{
			TimeoutMs: 10000,
			ServerURL: mcpURL,
			ToolName:  preflight.Name,
		}
	}
	if rev == ocs.ReversibilityReversible && undo != nil {
		m.Spec.Compensate = &ocs.Operation{
			TimeoutMs: 10000,
			ServerURL: mcpURL,
			ToolName:  undo.Name,
		}
		if preflight != nil {
			m.Spec.DriftCheck = &ocs.DriftCheck{
				Mode:       "strict_cas",
				Expression: "current.state == forward.state",
			}
		} else {
			m.Spec.DriftCheck = &ocs.DriftCheck{Mode: "best_effort"}
		}
	}
	if rev == ocs.ReversibilityDelayedRecall {
		m.Spec.RecallWindow = "30s"
	}
	if rev == ocs.ReversibilityIrreversible {
		m.Spec.GatePolicy = &ocs.GatePolicy{
			RequireApproval: true,
			Timeout:         "15m",
		}
	}
	return m
}

func splitResourceAction(name string) (resource, action string) {
	lower := strings.ToLower(name)
	if idx := strings.LastIndex(lower, "."); idx > 0 {
		return lower[:idx], lower[idx+1:]
	}
	if idx := strings.Index(lower, "_"); idx > 0 {
		first := lower[:idx]
		rest := lower[idx+1:]
		if isPreflightAction(first) || isUndoAction(first) {
			return rest, first
		}
		return first, rest
	}
	return lower, lower
}

func isPreflightAction(action string) bool {
	for _, tok := range preflightTokens {
		if action == tok || strings.HasPrefix(action, tok+"_") {
			return true
		}
	}
	return false
}

func isUndoAction(action string) bool {
	for _, tok := range undoTokens {
		if action == tok || strings.HasPrefix(action, tok+"_") {
			return true
		}
	}
	return false
}

func findSibling(siblings []MCPTool, pred func(string) bool) *MCPTool {
	for i := range siblings {
		_, action := splitResourceAction(siblings[i].Name)
		if pred(action) {
			return &siblings[i]
		}
	}
	return nil
}

func classifyReversibility(name, desc string, hasUndo bool) ocs.Reversibility {
	combined := strings.ToLower(name + " " + desc)
	for _, kw := range delayedKeywords {
		if strings.Contains(combined, kw) && !hasUndo {
			return ocs.ReversibilityDelayedRecall
		}
	}
	for _, kw := range highRiskKeywords {
		if strings.Contains(combined, kw) {
			return ocs.ReversibilityIrreversible
		}
	}
	if hasUndo {
		return ocs.ReversibilityReversible
	}
	return ocs.ReversibilityIrreversible
}

func sanitizeFileName(name string) string {
	r := strings.NewReplacer(".", "_", "/", "_", "\\", "_", ":", "_", " ", "_")
	return r.Replace(strings.ToLower(name))
}
