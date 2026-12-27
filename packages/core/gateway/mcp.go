package gateway

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

const (
	// MCPProtocolVersion is the primary MCP 2026-07-28 protocol version.
	MCPProtocolVersion = "2026-07-28"
	// LegacyMCPVersion20251125 and LegacyMCPVersion20250326 are supported for dual-era clients.
	LegacyMCPVersion20251125 = "2025-11-25"
	LegacyMCPVersion20250326 = "2025-03-26"

	HeaderProtocolVersion = "MCP-Protocol-Version"
	HeaderMCPMethod       = "Mcp-Method"
	HeaderMCPName         = "Mcp-Name"
	HeaderMCPSessionID    = "Mcp-Session-Id"
	HeaderRunID           = "X-Sagad-Run-ID"
	HeaderIdempotencyKey  = "Idempotency-Key"

	// JSON-RPC 2.0 error codes (fail-closed, deterministic classification).
	CodeLedgerUnavailable  = -32001
	CodePolicyDenied       = -32002
	CodeAwaitingGate       = -32003
	CodeRunFenced          = -32004
	CodeRunOwnerMismatch   = -32005
	CodeDriverMisconfig    = -32006
	CodeExecutionFailed    = -32007
	CodeOutcomeUnknown     = -32008
	CodeHeaderMismatch     = -32020

	maxMCPBodyBytes = 1 << 20 // 1 MiB.
)

type jsonRPCRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      any           `json:"id"`
	Result  any           `json:"result,omitempty"`
	Error   *jsonRPCError `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type mcpSession struct {
	agentID         string
	protocolVersion string
	defaultRunID    string
}

// MCPHandler implements the dual-era MCP Streamable HTTP endpoint supporting
// both 2026-07-28 (SEP-2243 strict headers) and legacy 2025-11-25 / 2025-03-26
// initialize/session handshakes.
type MCPHandler struct {
	exec           *Executor
	manifests      map[string]*ocs.Manifest
	allowedOrigins map[string]bool
	mu             sync.RWMutex
	sessions       map[string]*mcpSession
}

// NewMCPHandler builds an MCPHandler with strict Origin validation and dual-era MCP support.
func NewMCPHandler(exec *Executor, manifests map[string]*ocs.Manifest, allowedOrigins []string) *MCPHandler {
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowed[strings.TrimSpace(o)] = true
	}
	return &MCPHandler{
		exec:           exec,
		manifests:      manifests,
		allowedOrigins: allowed,
		sessions:       make(map[string]*mcpSession),
	}
}

// ServeHTTP routes GET /healthz, POST /mcp, GET /mcp (405), and DELETE /mcp.
func (h *MCPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}

	// Origin validation (DNS rebinding protection).
	if origin := r.Header.Get("Origin"); origin != "" && !h.allowedOrigins[origin] {
		http.Error(w, "origin forbidden", http.StatusForbidden)
		return
	}

	switch r.Method {
	case http.MethodGet:
		http.Error(w, "SSE streaming not offered", http.StatusMethodNotAllowed)
		return
	case http.MethodDelete:
		sid := strings.TrimSpace(r.Header.Get(HeaderMCPSessionID))
		if sid != "" {
			agentID := AgentIDFromContext(r.Context())
			h.mu.Lock()
			if sess, ok := h.sessions[sid]; ok && (sess.agentID == "" || agentID == "" || sess.agentID == agentID) {
				delete(h.sessions, sid)
			}
			h.mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
		return
	case http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxMCPBodyBytes)
	var req jsonRPCRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "parse error", err.Error())
		return
	}

	agentID := AgentIDFromContext(r.Context())
	sessionID := strings.TrimSpace(r.Header.Get(HeaderMCPSessionID))
	headerProto := strings.TrimSpace(r.Header.Get(HeaderProtocolVersion))
	headerMethod := r.Header.Get(HeaderMCPMethod)

	// Legacy Streamable HTTP notifications & ping do not carry SEP-2243 headers.
	if req.Method == "notifications/initialized" || strings.HasPrefix(req.Method, "notifications/") {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	// Dual-era negotiation:
	// - Modern (2026-07-28): requires MCP-Protocol-Version=2026-07-28 and matching Mcp-Method header.
	// - Legacy (2025-11-25 / 2025-03-26): initialize handshake issues Mcp-Session-Id and
	//   subsequent calls carrying that session ID (or a legacy protocol header) do not require
	//   Mcp-Method / Mcp-Name headers.
	isLegacy := false
	if req.Method == "initialize" {
		clientVer, _ := req.Params["protocolVersion"].(string)
		negotiated := negotiateProtocolVersion(clientVer)
		sid := generateSessionID()
		defRunID := generateRunID()
		h.mu.Lock()
		h.sessions[sid] = &mcpSession{
			agentID:         agentID,
			protocolVersion: negotiated,
			defaultRunID:    defRunID,
		}
		h.mu.Unlock()
		w.Header().Set(HeaderMCPSessionID, sid)
		w.Header().Set(HeaderRunID, defRunID)
		writeRPCResult(w, req.ID, map[string]any{
			"protocolVersion": negotiated,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "sagad", "version": "0.1.0-alpha"},
		})
		return
	}

	var sess *mcpSession
	if sessionID != "" {
		h.mu.RLock()
		sess = h.sessions[sessionID]
		h.mu.RUnlock()
		if sess != nil && (sess.agentID == "" || agentID == "" || sess.agentID == agentID) {
			isLegacy = true
		} else if sess != nil {
			writeRPCError(w, http.StatusForbidden, req.ID, CodeRunOwnerMismatch, "RUN_OWNER_MISMATCH", "session belongs to another agent")
			return
		}
	}
	if !isLegacy && isSupportedLegacyVersion(headerProto) {
		isLegacy = true
	}

	if !isLegacy {
		if headerProto != MCPProtocolVersion {
			writeRPCError(w, http.StatusBadRequest, req.ID, CodeHeaderMismatch, "HEADER_MISMATCH", "missing or unsupported MCP-Protocol-Version")
			return
		}
		if headerMethod != req.Method {
			writeRPCError(w, http.StatusBadRequest, req.ID, CodeHeaderMismatch, "HEADER_MISMATCH", "Mcp-Method header does not match JSON-RPC method")
			return
		}
	} else if headerMethod != "" && headerMethod != req.Method {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeHeaderMismatch, "HEADER_MISMATCH", "Mcp-Method header does not match JSON-RPC method")
		return
	}

	switch req.Method {
	case "ping":
		writeRPCResult(w, req.ID, map[string]any{})

	case "server/discover":
		writeRPCResult(w, req.ID, map[string]any{
			"protocolVersion": MCPProtocolVersion,
			"serverInfo":      map[string]any{"name": "sagad", "version": "0.1.0-alpha"},
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"transports":      []string{"streamable-http"},
			"endpoint":        "/mcp",
		})

	case "tools/list":
		names := make([]string, 0, len(h.manifests))
		for n := range h.manifests {
			names = append(names, n)
		}
		sort.Strings(names)
		tools := make([]map[string]any, 0, len(names))
		for _, n := range names {
			m := h.manifests[n]
			tools = append(tools, map[string]any{
				"name":        m.Metadata.Name,
				"description": m.Metadata.Description,
				"inputSchema": m.Spec.InputSchema,
				"ttlMs":       30000,
				"cacheScope":  "private",
			})
		}
		writeRPCResult(w, req.ID, map[string]any{"tools": tools})

	case "tools/call":
		toolName, _ := req.Params["name"].(string)
		rawHeaderName := r.Header.Get(HeaderMCPName)
		if !isLegacy {
			headerName := decodeMCPNameHeader(rawHeaderName)
			if headerName == "" || headerName != toolName {
				writeRPCError(w, http.StatusBadRequest, req.ID, CodeHeaderMismatch, "HEADER_MISMATCH", "Mcp-Name header does not match params.name")
				return
			}
		} else if rawHeaderName != "" {
			if decodeMCPNameHeader(rawHeaderName) != toolName {
				writeRPCError(w, http.StatusBadRequest, req.ID, CodeHeaderMismatch, "HEADER_MISMATCH", "Mcp-Name header does not match params.name")
				return
			}
		}

		var args map[string]any
		if rawArgs, exists := req.Params["arguments"]; exists && rawArgs != nil {
			var ok bool
			args, ok = rawArgs.(map[string]any)
			if !ok {
				writeRPCError(w, http.StatusBadRequest, req.ID, -32602, "invalid params", "params.arguments must be a JSON object")
				return
			}
		}
		if args == nil {
			args = map[string]any{}
		}

		runID := strings.TrimSpace(r.Header.Get(HeaderRunID))
		if runID == "" {
			if meta, ok := req.Params["_meta"].(map[string]any); ok {
				if id, ok := meta["io.sagad/runId"].(string); ok {
					runID = strings.TrimSpace(id)
				}
			}
		}
		if runID == "" && sess != nil && sess.defaultRunID != "" {
			runID = sess.defaultRunID
		}
		if runID == "" {
			runID = generateRunID()
		}
		w.Header().Set(HeaderRunID, runID)

		callKey := extractClientCallKey(r, req.Params)

		res, err := h.exec.ExecuteToolCall(r.Context(), CallRequest{
			RunID:         runID,
			AgentID:       agentID,
			ToolName:      toolName,
			ClientCallKey: callKey,
			Input:         args,
		})
		if err != nil {
			h.writeToolError(w, req.ID, err)
			return
		}

		serialized, _ := json.Marshal(res)
		structured := map[string]any{
			"run_id":   res.RunID,
			"step_seq": res.StepSeq,
			"state":    res.State,
		}
		if len(res.Extracted) > 0 {
			structured["extracted"] = res.Extracted
		}
		if res.Message != "" {
			structured["message"] = res.Message
		}
		writeRPCResult(w, req.ID, map[string]any{
			"content":           []map[string]any{{"type": "text", "text": string(serialized)}},
			"structuredContent": structured,
			"isError":           false,
		})

	default:
		writeRPCError(w, http.StatusNotFound, req.ID, -32601, "method not found", req.Method)
	}
}

func (h *MCPHandler) writeToolError(w http.ResponseWriter, reqID any, err error) {
	var ge *GateError
	var uoe *OutcomeUnknownError
	switch {
	case errors.As(err, &ge):
		writeRPCError(w, http.StatusOK, reqID, CodeAwaitingGate, "AWAITING_GATE", ge)
	case errors.Is(err, ErrPolicyDenied):
		writeRPCError(w, http.StatusForbidden, reqID, CodePolicyDenied, "POLICY_DENIED", err.Error())
	case errors.Is(err, saga.ErrRunFenced):
		writeRPCError(w, http.StatusConflict, reqID, CodeRunFenced, "RUN_FENCED", err.Error())
	case errors.Is(err, saga.ErrRunOwnerMismatch):
		writeRPCError(w, http.StatusForbidden, reqID, CodeRunOwnerMismatch, "RUN_OWNER_MISMATCH", err.Error())
	case errors.Is(err, runner.ErrUnsupportedDriver), errors.Is(err, runner.ErrSecretNotFound):
		writeRPCError(w, http.StatusInternalServerError, reqID, CodeDriverMisconfig, "DRIVER_MISCONFIGURED", err.Error())
	case errors.Is(err, runner.ErrDriftDetected), errors.Is(err, runner.ErrNonRetryable), errors.Is(err, runner.ErrSSRFBlocked), errors.Is(err, ErrIdempotencyConflict):
		writeRPCError(w, http.StatusBadGateway, reqID, CodeExecutionFailed, "EXECUTION_FAILED", err.Error())
	case errors.As(err, &uoe):
		writeRPCError(w, http.StatusGatewayTimeout, reqID, CodeOutcomeUnknown, "OUTCOME_UNKNOWN", uoe)
	case errors.Is(err, runner.ErrIndeterminateOutcome):
		writeRPCError(w, http.StatusGatewayTimeout, reqID, CodeOutcomeUnknown, "OUTCOME_UNKNOWN", err.Error())
	default:
		writeRPCError(w, http.StatusServiceUnavailable, reqID, CodeLedgerUnavailable, "LEDGER_UNAVAILABLE", err.Error())
	}
}

func extractClientCallKey(r *http.Request, params map[string]any) string {
	if k := strings.TrimSpace(r.Header.Get(HeaderIdempotencyKey)); k != "" {
		return k
	}
	if meta, ok := params["_meta"].(map[string]any); ok {
		if k, ok := meta["io.sagad/callKey"].(string); ok && strings.TrimSpace(k) != "" {
			return strings.TrimSpace(k)
		}
		if k, ok := meta["idempotencyKey"].(string); ok && strings.TrimSpace(k) != "" {
			return strings.TrimSpace(k)
		}
	}
	return ""
}

func negotiateProtocolVersion(clientVer string) string {
	switch strings.TrimSpace(clientVer) {
	case MCPProtocolVersion:
		return MCPProtocolVersion
	case LegacyMCPVersion20251125:
		return LegacyMCPVersion20251125
	case LegacyMCPVersion20250326:
		return LegacyMCPVersion20250326
	default:
		return LegacyMCPVersion20251125
	}
}

func isSupportedLegacyVersion(v string) bool {
	return v == LegacyMCPVersion20251125 || v == LegacyMCPVersion20250326
}

func decodeMCPNameHeader(val string) string {
	const prefix = "=?base64?"
	const suffix = "?="
	if strings.HasPrefix(val, prefix) && strings.HasSuffix(val, suffix) {
		inner := val[len(prefix) : len(val)-len(suffix)]
		decoded, err := base64.StdEncoding.DecodeString(inner)
		if err == nil {
			return string(decoded)
		}
	}
	return val
}

func generateRunID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "run_" + hex.EncodeToString(b[:])
}

func generateSessionID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "sess_" + hex.EncodeToString(b[:])
}

func writeRPCResult(w http.ResponseWriter, id, result any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func writeRPCError(w http.ResponseWriter, httpStatus int, id any, code int, msg string, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &jsonRPCError{
			Code:    code,
			Message: msg,
			Data:    data,
		},
	})
}
