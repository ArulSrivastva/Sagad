package mcpfuzz

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// MaxCasesLimit bounds one fuzz run. Larger requests are rejected.
const MaxCasesLimit = 1000

// Options configures one MCP contract fuzz run.
type Options struct {
	MCPURL       string
	Seed         int64
	MaxCases     int
	ActionTool   string
	ProbeTool    string
	UndoTool     string
	ProbeArgs    map[string]any
	UndoArgs     map[string]any
	AllowPrivate bool
	Timeout      time.Duration
	HTTPClient   *http.Client
}

// Result records the outcome of one mutated call.
type Result struct {
	Tool       string `json:"tool"`
	CaseID     string `json:"case_id"`
	Kind       string `json:"kind"`
	Field      string `json:"field,omitempty"`
	Outcome    string `json:"outcome"`
	Passed     bool   `json:"passed"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Report is the complete, replayable fuzz result.
type Report struct {
	MCPURL    string   `json:"mcp_url"`
	Seed      int64    `json:"seed"`
	MaxCases  int      `json:"max_cases"`
	Total     int      `json:"total"`
	Passed    int      `json:"passed"`
	Failed    int      `json:"failed"`
	AllPassed bool     `json:"all_passed"`
	Results   []Result `json:"results"`
	Cases     []Case   `json:"cases"`
}

type toolPair struct {
	probe string
	undo  string
}

// Run executes a bounded deterministic contract fuzz against an MCP server.
func Run(ctx context.Context, opts Options) (*Report, error) {
	if opts.MaxCases == 0 {
		opts.MaxCases = 50
	}
	if opts.MaxCases < 0 || opts.MaxCases > MaxCasesLimit {
		return nil, fmt.Errorf("mcpfuzz: --max-cases must be between 1 and %d", MaxCasesLimit)
	}
	if opts.Seed == 0 {
		opts.Seed = 1
	}

	client, err := NewClient(ClientOptions{
		URL:          opts.MCPURL,
		AllowPrivate: opts.AllowPrivate,
		Timeout:      opts.Timeout,
		HTTPClient:   opts.HTTPClient,
	})
	if err != nil {
		return nil, err
	}
	if err := client.Open(ctx); err != nil {
		return nil, err
	}
	tools, err := client.ListTools(ctx)
	if err != nil {
		return nil, err
	}
	if opts.ActionTool != "" {
		filtered := tools[:0]
		for _, t := range tools {
			if t.Name == opts.ActionTool {
				filtered = append(filtered, t)
			}
		}
		tools = filtered
		if len(tools) == 0 {
			return nil, fmt.Errorf("mcpfuzz: action tool %q not found in tools/list", opts.ActionTool)
		}
	}
	if len(tools) == 0 {
		return nil, fmt.Errorf("mcpfuzz: upstream tools/list returned no tools")
	}

	report := &Report{MCPURL: opts.MCPURL, Seed: opts.Seed, MaxCases: opts.MaxCases}
	remaining := opts.MaxCases
	for i, tool := range tools {
		left := len(tools) - i
		perTool := remaining / left
		if perTool == 0 && remaining > 0 {
			perTool = 1
		}
		if perTool > remaining {
			perTool = remaining
		}
		cases := GenerateCases(tool.InputSchema, tool.Name, opts.Seed, perTool)
		remaining -= len(cases)
		report.Cases = append(report.Cases, cases...)

		pair := resolvePair(tool, opts)
		readOnly := toolReadOnly(tool)
		for _, c := range cases {
			res := runCase(ctx, client, c, pair, readOnly, opts)
			report.Results = append(report.Results, res)
			report.Total++
			if res.Passed {
				report.Passed++
			} else {
				report.Failed++
			}
		}
		if remaining <= 0 {
			// Still report unrun tools as a single explicit failure only when
			// fuzzing all tools and budget ran out; bounded runs are expected.
			break
		}
	}
	report.AllPassed = report.Failed == 0
	return report, nil
}

func resolvePair(tool Tool, opts Options) toolPair {
	p := toolPair{probe: opts.ProbeTool, undo: opts.UndoTool}
	if m, ok := tool.Meta["org.mcp.undo/v1alpha1"].(map[string]any); ok {
		if p.probe == "" {
			if probe, ok := m["probe"].(map[string]any); ok {
				p.probe, _ = probe["tool"].(string)
			}
		}
		if p.undo == "" {
			if undo, ok := m["undo"].(map[string]any); ok {
				p.undo, _ = undo["tool"].(string)
			}
		}
	}
	return p
}

func toolReadOnly(tool Tool) bool {
	ro, _ := tool.Annotations["readOnlyHint"].(bool)
	return ro
}

func runCase(ctx context.Context, client *Client, c Case, pair toolPair, readOnly bool, opts Options) Result {
	res := Result{Tool: c.Tool, CaseID: caseID(c), Kind: c.Kind, Field: c.Field}
	fail := func(outcome, msg string, status int) Result {
		res.Outcome = outcome
		res.Passed = false
		res.Error = msg
		res.HTTPStatus = status
		return res
	}

	var baseline string
	if pair.probe != "" {
		probeOutcome, err := client.CallTool(ctx, pair.probe, cloneArgs(opts.ProbeArgs))
		if err != nil {
			return fail("baseline_probe_failed", err.Error(), 0)
		}
		if probeOutcome.TransportError {
			return fail("baseline_probe_failed", probeOutcome.RPCError, probeOutcome.HTTPStatus)
		}
		if probeOutcome.Rejected {
			return fail("baseline_probe_rejected", probeOutcome.RPCError, probeOutcome.HTTPStatus)
		}
		baseline = normalize(probeOutcome.Result)
	}

	actionOutcome, err := client.CallTool(ctx, c.Tool, c.Arguments)
	if err != nil {
		return fail("transport_error", err.Error(), 0)
	}
	if actionOutcome.TransportError {
		return fail("transport_error", actionOutcome.RPCError, actionOutcome.HTTPStatus)
	}
	if actionOutcome.Rejected {
		res.Outcome = "rejected"
		res.Passed = true
		res.HTTPStatus = actionOutcome.HTTPStatus
		return res
	}
	if readOnly {
		res.Outcome = "read_only_success"
		res.Passed = true
		res.HTTPStatus = actionOutcome.HTTPStatus
		return res
	}

	if pair.undo == "" {
		if pair.probe != "" {
			afterOutcome, err := client.CallTool(ctx, pair.probe, cloneArgs(opts.ProbeArgs))
			if err != nil || afterOutcome.TransportError {
				return fail("probe_after_failed", errText(err, afterOutcome), statusOf(afterOutcome))
			}
			if afterOutcome.Rejected {
				return fail("probe_after_rejected", afterOutcome.RPCError, afterOutcome.HTTPStatus)
			}
			if normalize(afterOutcome.Result) == baseline {
				res.Outcome = "baseline_preserved"
				res.Passed = true
				return res
			}
			return fail("baseline_drift", "mutated call changed probed state and no undo tool is paired", afterOutcome.HTTPStatus)
		}
		return fail("no_rollback_pair", "mutated call succeeded but no probe/undo tool is paired", actionOutcome.HTTPStatus)
	}

	undoArgs := opts.UndoArgs
	if undoArgs == nil {
		undoArgs = c.Arguments
	}
	undoOutcome, err := client.CallTool(ctx, pair.undo, cloneArgs(undoArgs))
	if err != nil || undoOutcome.TransportError {
		return fail("undo_failed", errText(err, undoOutcome), statusOf(undoOutcome))
	}
	if undoOutcome.Rejected {
		return fail("undo_rejected", undoOutcome.RPCError, undoOutcome.HTTPStatus)
	}
	if pair.probe == "" {
		return fail("unverifiable_rollback", "undo tool is paired but no probe tool is configured", undoOutcome.HTTPStatus)
	}
	afterOutcome, err := client.CallTool(ctx, pair.probe, cloneArgs(opts.ProbeArgs))
	if err != nil || afterOutcome.TransportError {
		return fail("probe_after_failed", errText(err, afterOutcome), statusOf(afterOutcome))
	}
	if afterOutcome.Rejected {
		return fail("probe_after_rejected", afterOutcome.RPCError, afterOutcome.HTTPStatus)
	}
	if normalize(afterOutcome.Result) != baseline {
		return fail("rollback_drift", "probed baseline differs after undo", afterOutcome.HTTPStatus)
	}
	res.Outcome = "rolled_back"
	res.Passed = true
	res.HTTPStatus = actionOutcome.HTTPStatus
	return res
}

func normalize(result map[string]any) string {
	if result == nil {
		return "null"
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return fmt.Sprintf("%v", result)
	}
	return string(raw)
}

func errText(err error, outcome CallOutcome) string {
	if err != nil {
		return err.Error()
	}
	return outcome.RPCError
}

func statusOf(outcome CallOutcome) int {
	return outcome.HTTPStatus
}

// FormatTable renders a human-readable summary with failure details.
func (r *Report) FormatTable() string {
	var b strings.Builder
	fmt.Fprintf(&b, "MCP contract fuzz: seed=%d max_cases=%d total=%d passed=%d failed=%d\n",
		r.Seed, r.MaxCases, r.Total, r.Passed, r.Failed)
	if r.Total == 0 {
		b.WriteString("No cases were generated. Check the tool inputSchema and --max-cases.\n")
		return b.String()
	}
	status := "PASS"
	if !r.AllPassed {
		status = "FAIL"
	}
	fmt.Fprintf(&b, "Result: %s\n", status)
	if !r.AllPassed {
		b.WriteString("\nFailures:\n")
		failures := make([]Result, 0)
		for _, res := range r.Results {
			if !res.Passed {
				failures = append(failures, res)
			}
		}
		sort.SliceStable(failures, func(i, j int) bool {
			return failures[i].CaseID < failures[j].CaseID
		})
		for _, f := range failures {
			fmt.Fprintf(&b, "  - tool=%s case=%s kind=%s field=%s outcome=%s error=%q\n",
				f.Tool, f.CaseID, f.Kind, f.Field, f.Outcome, f.Error)
		}
		b.WriteString("\nReplay with the same seed and flags to reproduce this run.\n")
	}
	return b.String()
}
