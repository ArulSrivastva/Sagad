package runner_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
)

const mockStdioEnv = "SAGAD_MCP_STDIO_MOCK"

// TestMCPStdioMockHelper is the minimal local stdio MCP server the
// integration tests spawn (re-executing this test binary). It is a
// no-op unless mockStdioEnv is set in the child environment.
func TestMCPStdioMockHelper(t *testing.T) {
	if os.Getenv(mockStdioEnv) != "1" {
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
			continue // notifications/initialized etc.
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
			// A server notification before the response must be skipped.
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/progress", "params": map[string]any{}})
			switch req.Params.Name {
			case "probe":
				result = toolResult(map[string]any{"balance": state})
			case "act":
				state = 100
				result = toolResult(map[string]any{"balance": state})
			case "undo":
				state = 0
				result = toolResult(map[string]any{"balance": state})
			case "env_probe":
				result = toolResult(map[string]any{
					"host_secret_present":  os.Getenv("SAGAD_TEST_HOST_SECRET") != "",
					"explicit_env_present": os.Getenv("MOCK_EXPLICIT_ENV") == "yes",
					"path_present":         os.Getenv("PATH") != "",
				})
			case "sleep":
				time.Sleep(10 * time.Second)
				result = toolResult(map[string]any{"slept": true})
			default:
				result = map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": "unknown tool"}}}
			}
		}
		_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	os.Exit(0)
}

func toolResult(structured map[string]any) map[string]any {
	raw, _ := json.Marshal(structured)
	return map[string]any{
		"content":           []any{map[string]any{"type": "text", "text": string(raw)}},
		"structuredContent": structured,
	}
}

func mockStdioConfig(extraEnv ...string) runner.MCPStdioConfig {
	return runner.MCPStdioConfig{
		Command: os.Args[0],
		Args:    []string{"-test.run=TestMCPStdioMockHelper", "-test.v=false"},
		Env:     append([]string{mockStdioEnv + "=1"}, extraEnv...),
	}
}

func TestMCPStdioClientRoundtrip(t *testing.T) {
	ctx := context.Background()
	client, err := runner.StartMCPStdio(ctx, mockStdioConfig())
	if err != nil {
		t.Fatalf("StartMCPStdio: %v", err)
	}
	defer func() { _ = client.Close() }()

	for _, step := range []struct {
		tool string
		want float64
	}{
		{"probe", 0}, {"act", 100}, {"probe", 100}, {"undo", 0}, {"probe", 0},
	} {
		result, err := client.CallTool(ctx, step.tool, map[string]any{})
		if err != nil {
			t.Fatalf("CallTool %s: %v", step.tool, err)
		}
		sc, _ := result["structuredContent"].(map[string]any)
		got, _ := sc["balance"].(json.Number)
		if fmt.Sprint(got) != fmt.Sprint(step.want) && got.String() != strings.TrimSuffix(fmt.Sprint(step.want), ".0") {
			t.Fatalf("%s balance=%v want %v (result=%v)", step.tool, sc["balance"], step.want, result)
		}
	}
}

func TestMCPStdioDoesNotInheritHostSecrets(t *testing.T) {
	t.Setenv("SAGAD_TEST_HOST_SECRET", "must-not-leak")
	ctx := context.Background()
	client, err := runner.StartMCPStdio(ctx, mockStdioConfig("MOCK_EXPLICIT_ENV=yes"))
	if err != nil {
		t.Fatalf("StartMCPStdio: %v", err)
	}
	defer func() { _ = client.Close() }()

	result, err := client.CallTool(ctx, "env_probe", nil)
	if err != nil {
		t.Fatalf("env_probe: %v", err)
	}
	sc, _ := result["structuredContent"].(map[string]any)
	if sc["host_secret_present"] != false {
		t.Fatalf("host secret leaked into stdio child: %v", sc)
	}
	if sc["explicit_env_present"] != true || sc["path_present"] != true {
		t.Fatalf("explicit env / PATH missing in stdio child: %v", sc)
	}
}

func TestMCPStdioTimeoutKillsProcess(t *testing.T) {
	client, err := runner.StartMCPStdio(context.Background(), mockStdioConfig())
	if err != nil {
		t.Fatalf("StartMCPStdio: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := client.CallTool(ctx, "sleep", nil); err == nil {
		t.Fatal("expected timeout error from sleep tool")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("timeout took %v; process tree was not killed promptly", elapsed)
	}
	if _, err := client.CallTool(context.Background(), "probe", nil); err == nil {
		t.Fatal("expected closed-client error after timeout kill")
	}
	_ = client.Close()
}

func TestSplitCommandLine(t *testing.T) {
	cases := []struct {
		in      string
		want    []string
		wantErr bool
	}{
		{in: "npx -y server /tmp", want: []string{"npx", "-y", "server", "/tmp"}},
		{in: `python3 "my server.py" --flag='a b'`, want: []string{"python3", "my server.py", "--flag=a b"}},
		{in: `cmd a\ b`, want: []string{"cmd", "a b"}},
		{in: "", wantErr: true},
		{in: `cmd "unterminated`, wantErr: true},
	}
	for _, tc := range cases {
		got, err := runner.SplitCommandLine(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("SplitCommandLine(%q): expected error, got %v", tc.in, got)
			}
			continue
		}
		if err != nil || strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("SplitCommandLine(%q)=%v,%v want %v", tc.in, got, err, tc.want)
		}
	}
}

// TestMCPDriverStdioManifestOperation drives driver: mcp command/args
// through the real MCPDriver against the mock stdio server.
func TestMCPDriverStdioManifestOperation(t *testing.T) {
	t.Setenv("SAGAD_TEST_HOST_SECRET", "must-not-leak")
	driver := runner.NewMCPDriver(runner.HTTPDriverConfig{})
	defer func() { _ = driver.Close() }()

	op := func(tool string) *ocs.Operation {
		return &ocs.Operation{
			TimeoutMs: 10000,
			Command:   os.Args[0],
			Args:      []string{"-test.run=TestMCPStdioMockHelper", "-test.v=false"},
			Env:       map[string]string{mockStdioEnv: "1", "MOCK_EXPLICIT_ENV": "yes"},
			ToolName:  tool,
		}
	}
	manifest := &ocs.Manifest{Spec: ocs.Spec{Driver: ocs.DriverMCP}}
	ctx := context.Background()
	for _, step := range []struct {
		tool string
		want string
	}{
		{"act", "100"}, {"probe", "100"}, {"undo", "0"},
	} {
		res, err := driver.ExecuteForward(ctx, runner.ExecRequest{
			Manifest: manifest, Operation: op(step.tool),
			Context: runner.TemplateContext{Input: map[string]any{}},
		})
		if err != nil {
			t.Fatalf("ExecuteForward %s: %v", step.tool, err)
		}
		if got := fmt.Sprint(res.Extracted["balance"]); got != step.want {
			t.Fatalf("%s balance=%s want %s", step.tool, got, step.want)
		}
	}
	res, err := driver.ExecutePreflight(ctx, runner.ExecRequest{
		Manifest: manifest, Operation: op("env_probe"),
		Context: runner.TemplateContext{Input: map[string]any{}},
	})
	if err != nil {
		t.Fatalf("env_probe: %v", err)
	}
	if res.Extracted["host_secret_present"] != false {
		t.Fatalf("host secret leaked via driver stdio env: %v", res.Extracted)
	}
}
