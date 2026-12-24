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

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

const (
	// MCPProtocolVersion is the required MCP 2026-07-28 protocol version.
	MCPProtocolVersion = "2026-07-28"

	HeaderProtocolVersion = "MCP-Protocol-Version"
	HeaderMCPMethod       = "Mcp-Method"
	HeaderMCPName         = "Mcp-Name"
	HeaderRunID           = "X-Sagad-Run-ID"

	// JSON-RPC 2.0 error codes (fail-closed).
	CodeLedgerUnavailable = -32001
	CodePolicyDenied      = -32002
	CodeAwaitingGate      = -32003
	CodeRunFenced         = -32004
	CodeRunOwnerMismatch  = -32005
	CodeHeaderMismatch    = -32020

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

// MCPHandler implements the MCP 2026-07-28 Streamable HTTP endpoint.
type MCPHandler struct {
	exec           *Executor
	manifests      map[string]*ocs.Manifest
	allowedOrigins map[string]bool
}

// NewMCPHandler builds an MCPHandler with strict Origin and SEP-2243 header validation.
func NewMCPHandler(exec *Executor, manifests map[string]*ocs.Manifest, allowedOrigins []string) *MCPHandler {
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowed[strings.TrimSpace(o)] = true
	}
	return &MCPHandler{
		exec:           exec,
		manifests:      manifests,
		allowedOrigins: allowed,
	}
}

// ServeHTTP routes GET /healthz and POST /mcp.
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
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Origin validation (DNS rebinding protection).
	if origin := r.Header.Get("Origin"); origin != "" && !h.allowedOrigins[origin] {
		http.Error(w, "origin forbidden", http.StatusForbidden)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxMCPBodyBytes)
	var req jsonRPCRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "parse error", err.Error())
		return
	}

	// SEP-2243 / MCP 2026-07-28 required headers.
	if r.Header.Get(HeaderProtocolVersion) != MCPProtocolVersion {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeHeaderMismatch, "HeaderMismatch", "missing or unsupported MCP-Protocol-Version")
		return
	}
	if r.Header.Get(HeaderMCPMethod) != req.Method {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeHeaderMismatch, "HeaderMismatch", "Mcp-Method header does not match JSON-RPC method")
		return
	}

	switch req.Method {
	case "server/discover":
		writeRPCResult(w, req.ID, map[string]any{
			"protocolVersion": MCPProtocolVersion,
			"serverInfo":      map[string]any{"name": "sagad", "version": "0.1.0-alpha"},
			"capabilities":    map[string]any{"tools": map[string]any{}},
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
		headerName := decodeMCPNameHeader(rawHeaderName)
		if headerName == "" || headerName != toolName {
			writeRPCError(w, http.StatusBadRequest, req.ID, CodeHeaderMismatch, "HeaderMismatch", "Mcp-Name header does not match params.name")
			return
		}
		args, _ := req.Params["arguments"].(map[string]any)
		if args == nil {
			args = map[string]any{}
		}
		runID := r.Header.Get(HeaderRunID)
		if runID == "" {
			if meta, ok := req.Params["_meta"].(map[string]any); ok {
				if id, ok := meta["io.sagad/runId"].(string); ok {
					runID = id
				}
			}
		}
		if runID == "" {
			runID = generateRunID()
		}
		w.Header().Set(HeaderRunID, runID)

		res, err := h.exec.ExecuteToolCall(r.Context(), CallRequest{
			RunID:    runID,
			AgentID:  AgentIDFromContext(r.Context()),
			ToolName: toolName,
			Input:    args,
		})
		if err != nil {
			var ge *GateError
			switch {
			case errors.As(err, &ge):
				writeRPCError(w, http.StatusAccepted, req.ID, CodeAwaitingGate, "AWAITING_GATE", ge)
			case errors.Is(err, ErrPolicyDenied):
				writeRPCError(w, http.StatusForbidden, req.ID, CodePolicyDenied, "POLICY_DENIED", err.Error())
			case errors.Is(err, saga.ErrRunFenced):
				writeRPCError(w, http.StatusConflict, req.ID, CodeRunFenced, "RUN_FENCED", err.Error())
			case errors.Is(err, saga.ErrRunOwnerMismatch):
				writeRPCError(w, http.StatusForbidden, req.ID, CodeRunOwnerMismatch, "RUN_OWNER_MISMATCH", err.Error())
			default:
				writeRPCError(w, http.StatusServiceUnavailable, req.ID, CodeLedgerUnavailable, "LEDGER_UNAVAILABLE", err.Error())
			}
			return
		}
		writeRPCResult(w, req.ID, res)

	default:
		writeRPCError(w, http.StatusNotFound, req.ID, -32601, "method not found", req.Method)
	}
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
