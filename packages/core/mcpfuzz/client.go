// Package mcpfuzz implements a bounded, deterministic contract fuzzer for
// upstream MCP tool servers. It discovers tools via tools/list, generates
// boundary inputs from each tool's JSON Schema, and verifies that every mutated
// call either fails closed cleanly or is rolled back to the probed baseline.
package mcpfuzz

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/runner"
)

const maxMCPResponseBytes = 4 << 20

// Tool describes one entry returned by an upstream MCP tools/list response.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
	Annotations map[string]any `json:"annotations,omitempty"`
	Meta        map[string]any `json:"_meta,omitempty"`
}

// CallOutcome captures the result of one upstream tool call.
type CallOutcome struct {
	Rejected       bool
	TransportError bool
	HTTPStatus     int
	RPCError       string
	IsError        bool
	Result         map[string]any
}

// Client is a small MCP Streamable HTTP JSON-RPC client used by the fuzzer.
type Client struct {
	endpoint string
	http     *http.Client
	session  string
	proto    string
	nextID   atomic.Int64
}

// ClientOptions configures an MCP fuzz client.
type ClientOptions struct {
	URL          string
	AllowPrivate bool
	Timeout      time.Duration
	HTTPClient   *http.Client
}

// NewClient validates the endpoint and builds a bounded MCP client. Loopback,
// private, and link-local targets are rejected unless AllowPrivate is set.
func NewClient(opts ClientOptions) (*Client, error) {
	raw := strings.TrimSpace(opts.URL)
	if raw == "" {
		return nil, fmt.Errorf("mcpfuzz: --mcp-url is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("mcpfuzz: invalid MCP URL %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("mcpfuzz: unsupported MCP URL scheme %q", u.Scheme)
	}
	if !opts.AllowPrivate {
		if err := rejectPrivateHost(u.Hostname()); err != nil {
			return nil, err
		}
	}

	hc := opts.HTTPClient
	if hc == nil {
		timeout := opts.Timeout
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		hc = &http.Client{Timeout: timeout}
	}
	return &Client{endpoint: raw, http: hc}, nil
}

func rejectPrivateHost(host string) error {
	if host == "" {
		return fmt.Errorf("mcpfuzz: empty MCP host")
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return fmt.Errorf("mcpfuzz: loopback MCP host %q is blocked; pass --allow-private-network for local testing", host)
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("mcpfuzz: resolve MCP host %q: %w", host, err)
	}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("mcpfuzz: private MCP address %q is blocked; pass --allow-private-network for local testing", ip.String())
		}
	}
	return nil
}

// Open performs the MCP initialize/initialized handshake.
func (c *Client) Open(ctx context.Context) error {
	sid, proto, ok := runner.DoMCPStreamableHandshake(ctx, c.http, c.endpoint, nil, "sagactl-fuzz")
	if !ok {
		return fmt.Errorf("mcpfuzz: MCP initialize handshake failed")
	}
	c.session = sid
	c.proto = proto
	return nil
}

func (c *Client) callRPC(ctx context.Context, method string, params any) (*runner.MCPJSONRPCEnvelope, int, error) {
	id := c.nextID.Add(1)
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
	}
	if params != nil {
		payload["params"] = params
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if c.session != "" {
		req.Header.Set("Mcp-Session-Id", c.session)
	}
	if c.proto != "" {
		req.Header.Set("MCP-Protocol-Version", c.proto)
	}
	req.Header.Set("Mcp-Method", method)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMCPResponseBytes))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode >= 400 {
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	env, err := runner.ParseMCPHTTPResponse(resp.Header.Get("Content-Type"), body, id)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("decode %s response: %w", method, err)
	}
	return env, resp.StatusCode, nil
}

// ListTools calls tools/list and returns the catalog sorted by tool name.
func (c *Client) ListTools(ctx context.Context) ([]Tool, error) {
	env, _, err := c.callRPC(ctx, "tools/list", nil)
	if err != nil {
		return nil, fmt.Errorf("mcpfuzz: tools/list: %w", err)
	}
	if env.Error != nil {
		return nil, fmt.Errorf("mcpfuzz: tools/list RPC error %d: %s", env.Error.Code, env.Error.Message)
	}
	raw, err := json.Marshal(env.Result["tools"])
	if err != nil {
		return nil, err
	}
	var tools []Tool
	if err := json.Unmarshal(raw, &tools); err != nil {
		return nil, fmt.Errorf("mcpfuzz: decode tools/list: %w", err)
	}
	sortTools(tools)
	return tools, nil
}

// CallTool calls tools/call and classifies the outcome. Protocol errors, HTTP
// errors, RPC errors, and MCP isError results are all treated as fail-closed.
func (c *Client) CallTool(ctx context.Context, name string, args map[string]any) (CallOutcome, error) {
	if args == nil {
		args = map[string]any{}
	}
	env, status, err := c.callRPC(ctx, "tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	})
	if err != nil {
		// Connection/transport failures are not contract rejections. They are
		// reported separately so an unreachable server cannot look like a pass.
		return CallOutcome{
			Rejected:       status != 0,
			TransportError: status == 0,
			HTTPStatus:     status,
			RPCError:       err.Error(),
		}, nil
	}
	if env.Error != nil {
		return CallOutcome{
			Rejected:   true,
			HTTPStatus: status,
			RPCError:   fmt.Sprintf("%d: %s", env.Error.Code, env.Error.Message),
		}, nil
	}
	if isErr, _ := env.Result["isError"].(bool); isErr {
		return CallOutcome{Rejected: true, HTTPStatus: status, IsError: true, Result: env.Result}, nil
	}
	return CallOutcome{HTTPStatus: status, Result: env.Result}, nil
}

func sortTools(tools []Tool) {
	for i := 1; i < len(tools); i++ {
		for j := i; j > 0 && tools[j].Name < tools[j-1].Name; j-- {
			tools[j], tools[j-1] = tools[j-1], tools[j]
		}
	}
}
