package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/internal/procgroup"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// MCPStdioConfig describes a local MCP server spoken to over stdin/stdout
// (newline-delimited JSON-RPC 2.0), the transport most local/CI MCP
// servers use instead of Streamable HTTP.
type MCPStdioConfig struct {
	// Command is the executable to spawn (no shell is involved).
	Command string
	// Args are passed verbatim as argv[1:].
	Args []string
	// Env holds explicit KEY=VALUE entries for the child. This is the
	// only way a secret reaches the child: host environment variables
	// are never inherited wholesale (see InheritEnv).
	Env []string
	// InheritEnv explicitly allows passing the full host environment.
	// Off by default so raw host secrets never leak into the child.
	InheritEnv bool
	// ClientName is reported in the MCP initialize handshake.
	ClientName string
}

const (
	maxMCPStdioLineBytes   = 4 << 20
	maxMCPStdioStderrBytes = 64 << 10
	mcpStdioCloseGrace     = 2 * time.Second
)

// hostEnvAllowlist is the minimal non-secret environment a spawned MCP
// server needs to start (PATH lookup, temp dir, locale, Windows system
// dirs). Everything else, secret-looking or not, stays on the host.
var hostEnvAllowlist = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true,
	"TMPDIR": true, "TEMP": true, "TMP": true, "LANG": true,
	"LC_ALL": true, "LC_CTYPE": true, "TERM": true, "TZ": true,
	"SYSTEMROOT": true, "WINDIR": true, "COMSPEC": true, "PATHEXT": true,
	"APPDATA": true, "LOCALAPPDATA": true, "USERPROFILE": true,
}

func looksLikeSecretEnvName(name string) bool {
	upper := strings.ToUpper(name)
	for _, marker := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH", "PRIVATE", "DSN", "DATABASE_URL"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

// sanitizedStdioEnv builds the child environment: allowlisted host vars
// (never secret-looking ones) plus the caller's explicit entries, unless
// the caller explicitly opted into inheriting the full host environment.
func sanitizedStdioEnv(cfg MCPStdioConfig) []string {
	var env []string
	if cfg.InheritEnv {
		env = append(env, os.Environ()...)
	} else {
		for _, kv := range os.Environ() {
			name, _, ok := strings.Cut(kv, "=")
			if ok && hostEnvAllowlist[strings.ToUpper(name)] && !looksLikeSecretEnvName(name) {
				env = append(env, kv)
			}
		}
	}
	return append(env, cfg.Env...)
}

// SplitCommandLine splits a --mcp-cmd string into argv, honoring single
// and double quotes and backslash escapes, without invoking a shell.
func SplitCommandLine(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	var quote rune
	escaped := false
	started := false
	for _, r := range s {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			escaped = true
			started = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			started = true
		case r == ' ' || r == '\t':
			if started || cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteRune(r)
			started = true
		}
	}
	if escaped {
		return nil, errors.New("mcp stdio: trailing backslash in command")
	}
	if quote != 0 {
		return nil, errors.New("mcp stdio: unterminated quote in command")
	}
	if started || cur.Len() > 0 {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, errors.New("mcp stdio: empty command")
	}
	return args, nil
}

type cappedStderr struct {
	mu  sync.Mutex
	buf []byte
}

func (c *cappedStderr) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := maxMCPStdioStderrBytes - len(c.buf); room > 0 {
		if len(p) > room {
			c.buf = append(c.buf, p[:room]...)
		} else {
			c.buf = append(c.buf, p...)
		}
	}
	return len(p), nil
}

func (c *cappedStderr) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.TrimSpace(string(c.buf))
}

// MCPStdioClient is a live stdio MCP session. Calls are serialized;
// the process tree is killed on timeout, context cancellation, or Close.
type MCPStdioClient struct {
	cfg    MCPStdioConfig
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
	stderr *cappedStderr

	mu     sync.Mutex // serializes JSON-RPC request/response pairs
	nextID int64
	closed bool
	waitCh chan error
}

// StartMCPStdio spawns the server, performs the initialize +
// notifications/initialized handshake, and returns a ready client.
// On any failure the process tree is killed before returning.
func StartMCPStdio(ctx context.Context, cfg MCPStdioConfig) (*MCPStdioClient, error) {
	if strings.TrimSpace(cfg.Command) == "" {
		return nil, errors.New("mcp stdio: command is required")
	}
	if cfg.ClientName == "" {
		cfg.ClientName = "sagad-mcp-stdio"
	}
	cmd := exec.Command(cfg.Command, cfg.Args...) // #nosec G204 -- command is operator/manifest-configured by design
	procgroup.ConfigureGroup(cmd)
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Env = sanitizedStdioEnv(cfg)
	stderr := &cappedStderr{}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp stdio: stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp stdio: stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("mcp stdio: start %q: %w", cfg.Command, err)
	}
	c := &MCPStdioClient{
		cfg: cfg, cmd: cmd, stdin: stdin,
		reader: bufio.NewReaderSize(stdout, 64*1024),
		stderr: stderr, waitCh: make(chan error, 1),
	}
	go func() { c.waitCh <- cmd.Wait() }()

	if _, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": cfg.ClientName, "version": "0.3.2"},
	}); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("mcp stdio: initialize handshake failed: %w%s", err, c.stderrSuffix())
	}
	if err := c.notify("notifications/initialized"); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("mcp stdio: initialized notification failed: %w%s", err, c.stderrSuffix())
	}
	return c, nil
}

func (c *MCPStdioClient) stderrSuffix() string {
	if s := c.stderr.String(); s != "" {
		return ": " + redact.Scrub(s)
	}
	return ""
}

// CallTool invokes one MCP tool and returns its result object.
func (c *MCPStdioClient) CallTool(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	if args == nil {
		args = map[string]any{}
	}
	return c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
}

func (c *MCPStdioClient) notify(method string) error {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	if err != nil {
		return err
	}
	_, err = c.stdin.Write(append(body, '\n'))
	return err
}

func (c *MCPStdioClient) call(ctx context.Context, method string, params map[string]any) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, errors.New("mcp stdio: client is closed")
	}
	c.nextID++
	id := c.nextID
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": method, "params": params,
	})
	if err != nil {
		return nil, err
	}
	if _, err := c.stdin.Write(append(body, '\n')); err != nil {
		c.killLocked()
		return nil, fmt.Errorf("mcp stdio: write %s: %w%s", method, err, c.stderrSuffix())
	}

	type outcome struct {
		result map[string]any
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := c.readResponse(id)
		done <- outcome{result, err}
	}()
	select {
	case <-ctx.Done():
		// Timeout/cancellation: kill the whole process group/tree so
		// the server (and anything it spawned) cannot linger.
		c.killLocked()
		<-done
		return nil, fmt.Errorf("mcp stdio: %s: %w", method, ctx.Err())
	case out := <-done:
		if out.err != nil {
			c.killLocked()
			return nil, fmt.Errorf("mcp stdio: %s: %w%s", method, out.err, c.stderrSuffix())
		}
		return out.result, nil
	}
}

// readResponse reads newline-delimited messages until the response with
// the expected id arrives, skipping server notifications/requests.
func (c *MCPStdioClient) readResponse(id int64) (map[string]any, error) {
	for {
		line, err := readBoundedLine(c.reader, maxMCPStdioLineBytes)
		if err != nil {
			return nil, err
		}
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(string(line)))
		dec.UseNumber()
		var env MCPJSONRPCEnvelope
		if err := dec.Decode(&env); err != nil {
			return nil, fmt.Errorf("invalid mcp stdio json message: %w", err)
		}
		if env.ID == nil {
			continue // notification or server-initiated request
		}
		if !rpcIDsEqual(env.ID, id) {
			continue
		}
		if env.Error != nil {
			return nil, fmt.Errorf("mcp error %d: %s", env.Error.Code, env.Error.Message)
		}
		if env.Result == nil {
			return map[string]any{}, nil
		}
		return env.Result, nil
	}
}

func readBoundedLine(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > max {
			return nil, fmt.Errorf("mcp stdio message exceeded %d byte limit", max)
		}
		switch {
		case err == nil:
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(line) > 0:
			return line, nil
		default:
			return nil, err
		}
	}
}

// killLocked terminates the process tree; caller holds c.mu (or the
// client is not yet published). The wait goroutine reaps the process.
func (c *MCPStdioClient) killLocked() {
	if c.closed {
		return
	}
	c.closed = true
	_ = c.stdin.Close()
	_ = procgroup.KillTree(c.cmd)
	// The wait error is expected here: we just killed the process tree,
	// so a signal exit is not a failure to report.
	if waitErr := <-c.waitCh; waitErr != nil {
		_ = waitErr
	}
}

// Close ends the session: stdin is closed so a well-behaved server exits
// on EOF, with a process-tree kill after a short grace period.
func (c *MCPStdioClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	_ = c.stdin.Close()
	select {
	case waitErr := <-c.waitCh:
		// Server exited on EOF; surface a non-zero exit to the caller.
		return waitErr
	case <-time.After(mcpStdioCloseGrace):
		_ = procgroup.KillTree(c.cmd)
		// The wait error is expected here: we just killed the process
		// tree after the grace period, so a signal exit is not a
		// failure to report.
		if waitErr := <-c.waitCh; waitErr != nil {
			_ = waitErr
		}
	}
	return nil
}
