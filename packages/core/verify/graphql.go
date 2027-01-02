package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// GraphQLRequest models a standard GraphQL-over-HTTP JSON request payload.
type GraphQLRequest struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName,omitempty"`
	Variables     map[string]any `json:"variables,omitempty"`
}

// GraphQLError models one entry in a GraphQL response's top-level "errors" array.
type GraphQLError struct {
	Message    string         `json:"message"`
	Path       []any          `json:"path,omitempty"`
	Extensions map[string]any `json:"extensions,omitempty"`
}

// GraphQLResponse is the decoded payload returned by a GraphQL HTTP endpoint.
type GraphQLResponse struct {
	Data       json.RawMessage `json:"data"`
	Errors     []GraphQLError  `json:"errors,omitempty"`
	StatusCode int             `json:"-"`
	RawBody    string          `json:"-"`
}

// GraphQLErrorFailure is returned when a GraphQL endpoint responds with HTTP 200 OK
// (or any 2xx) containing a non-empty "errors" array, including partial-data responses.
type GraphQLErrorFailure struct {
	StatusCode int
	Errors     []GraphQLError
	HasData    bool
}

func (e *GraphQLErrorFailure) Error() string {
	msgs := make([]string, 0, len(e.Errors))
	for _, ge := range e.Errors {
		msg := redact.Scrub(strings.TrimSpace(ge.Message))
		if msg == "" {
			msg = "<empty GraphQL error message>"
		}
		if len(ge.Path) > 0 {
			parts := make([]string, len(ge.Path))
			for i, seg := range ge.Path {
				parts[i] = fmt.Sprint(seg)
			}
			msg = fmt.Sprintf("%s (path=%s)", msg, strings.Join(parts, "."))
		}
		msgs = append(msgs, msg)
	}
	kind := "graphql errors"
	if e.HasData {
		kind = "partial graphql errors"
	}
	return fmt.Sprintf("HTTP %d %s: %s", e.StatusCode, kind, strings.Join(msgs, "; "))
}

// ParseGraphQLResponse validates an HTTP response from a GraphQL endpoint and fails closed
// whenever HTTP status is non-2xx, the body is not a JSON object, "errors" is non-empty
// (even alongside non-null "data"), or "data" is absent/null.
func ParseGraphQLResponse(statusCode int, body []byte) (*GraphQLResponse, error) {
	if statusCode < 200 || statusCode >= 300 {
		return nil, fmt.Errorf("graphql HTTP %d: %s", statusCode, redact.Scrub(strings.TrimSpace(string(body))))
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("graphql HTTP 200 returned empty body")
	}

	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return nil, fmt.Errorf("graphql response is not a valid JSON object: %w", err)
	}

	resp := &GraphQLResponse{
		StatusCode: statusCode,
		RawBody:    string(trimmed),
	}

	if rawData, ok := envelope["data"]; ok {
		resp.Data = rawData
	}

	hasNonNullData := len(bytes.TrimSpace(resp.Data)) > 0 && string(bytes.TrimSpace(resp.Data)) != "null"

	if rawErrors, ok := envelope["errors"]; ok {
		errTrim := bytes.TrimSpace(rawErrors)
		if len(errTrim) > 0 && string(errTrim) != "null" {
			var gqlErrs []GraphQLError
			if err := json.Unmarshal(errTrim, &gqlErrs); err != nil {
				return nil, fmt.Errorf("graphql response contains malformed errors field: %w", err)
			}
			if len(gqlErrs) > 0 {
				resp.Errors = gqlErrs
				return resp, &GraphQLErrorFailure{
					StatusCode: statusCode,
					Errors:     gqlErrs,
					HasData:    hasNonNullData,
				}
			}
		}
	}

	if !hasNonNullData {
		return resp, fmt.Errorf("graphql HTTP %d returned null or missing data", statusCode)
	}
	return resp, nil
}

// GraphQLVerifyConfig configures deterministic forward/undo verification against a GraphQL endpoint.
type GraphQLVerifyConfig struct {
	ToolName     string
	Endpoint     string
	Headers      map[string]string
	HTTPClient   *http.Client
	Probe        GraphQLRequest
	Forward      GraphQLRequest
	Compensate   GraphQLRequest
	IgnoreFields []string
	Timeout      time.Duration
}

// VerifyGraphQLPair executes preflight probe -> forward mutation -> undo mutation -> post-undo probe
// plus an idempotent undo replay against a GraphQL endpoint. Any HTTP 200 OK containing a non-empty
// GraphQL errors[] array (including partial errors) fails closed as LEFT_OVER.
func VerifyGraphQLPair(ctx context.Context, cfg GraphQLVerifyConfig) (*Report, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, errors.New("graphql verify requires non-empty Endpoint")
	}
	if strings.TrimSpace(cfg.Probe.Query) == "" || strings.TrimSpace(cfg.Forward.Query) == "" || strings.TrimSpace(cfg.Compensate.Query) == "" {
		return nil, errors.New("graphql verify requires Probe, Forward, and Compensate queries")
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	toolName := cfg.ToolName
	if strings.TrimSpace(toolName) == "" {
		toolName = "graphql-pair"
	}

	callGQL := func(reqPayload GraphQLRequest) (*GraphQLResponse, error) {
		bodyBytes, err := json.Marshal(reqPayload)
		if err != nil {
			return nil, fmt.Errorf("marshal graphql request: %w", err)
		}
		callCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		req, err := http.NewRequestWithContext(callCtx, http.MethodPost, cfg.Endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, fmt.Errorf("build graphql request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		for k, v := range cfg.Headers {
			req.Header.Set(k, v)
		}

		httpResp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("execute graphql request: %w", err)
		}
		defer func() { _ = httpResp.Body.Close() }()

		respBody, err := io.ReadAll(io.LimitReader(httpResp.Body, maxSubprocessOutputBytes))
		if err != nil {
			return nil, fmt.Errorf("read graphql response: %w", err)
		}
		return ParseGraphQLResponse(httpResp.StatusCode, respBody)
	}

	report := &Report{
		ToolName: toolName,
		Mode:     ModeManifest,
	}

	var beforeCanon string
	var beforeVal any

	// Phase 1: Happy-path roundtrip (probe -> forward -> compensate -> probe).
	p1Start := time.Now()
	p1 := PhaseResult{Phase: PhaseHappyPathRoundtrip}

	preResp, preErr := callGQL(cfg.Probe)
	if preErr != nil {
		p1.Status = StatusFail
		p1.EffectClass = EffectLeftOver
		p1.Detail = fmt.Sprintf("preflight probe failed: %v", preErr)
		report.Leftovers = buildGraphQLLeftovers(toolName, "GRAPHQL_PROBE_ERROR", p1.Detail, nil)
	} else {
		beforeCanon, beforeVal = ParseNormalizedState(string(preResp.Data), cfg.IgnoreFields)
		p1.Before = beforeCanon

		if _, fwdErr := callGQL(cfg.Forward); fwdErr != nil {
			p1.Status = StatusFail
			p1.EffectClass = EffectLeftOver
			p1.Detail = fmt.Sprintf("forward mutation failed: %v", fwdErr)
			report.Leftovers = buildGraphQLLeftovers(toolName, "GRAPHQL_FORWARD_ERROR", p1.Detail, nil)
		} else if _, undoErr := callGQL(cfg.Compensate); undoErr != nil {
			// Fail closed as LEFT_OVER on any GraphQL error (including HTTP 200 with partial errors[]).
			p1.Status = StatusFail
			p1.EffectClass = EffectLeftOver
			p1.Detail = fmt.Sprintf("compensate mutation failed closed: %v", undoErr)
			var residualDiffs []leftovers.ResidualItem
			if postResp, postErr := callGQL(cfg.Probe); postErr == nil {
				afterCanon, afterVal := ParseNormalizedState(string(postResp.Data), cfg.IgnoreFields)
				p1.After = afterCanon
				residualDiffs, _ = ComputeStateDiffs(beforeVal, afterVal, beforeCanon, afterCanon)
			}
			report.Leftovers = buildGraphQLLeftovers(toolName, "GRAPHQL_UNDO_ERROR", p1.Detail, residualDiffs)
		} else if postResp, postErr := callGQL(cfg.Probe); postErr != nil {
			p1.Status = StatusFail
			p1.EffectClass = EffectLeftOver
			p1.Detail = fmt.Sprintf("post-undo probe failed: %v", postErr)
			report.Leftovers = buildGraphQLLeftovers(toolName, "GRAPHQL_POST_PROBE_ERROR", p1.Detail, nil)
		} else {
			afterCanon, afterVal := ParseNormalizedState(string(postResp.Data), cfg.IgnoreFields)
			p1.After = afterCanon
			diffs, diffSummary := ComputeStateDiffs(beforeVal, afterVal, beforeCanon, afterCanon)
			if len(diffs) > 0 {
				p1.Status = StatusFail
				p1.EffectClass = EffectLeftOver
				p1.Detail = fmt.Sprintf("post-undo state drift: %s", diffSummary)
				report.Leftovers = buildGraphQLLeftovers(toolName, "GRAPHQL_STATE_DRIFT", p1.Detail, diffs)
			} else {
				p1.Status = StatusPass
				p1.EffectClass = EffectRestored
				p1.Detail = "forward mutation and GraphQL undo restored exact preflight state"
			}
		}
	}
	p1.DurationMs = time.Since(p1Start).Milliseconds()
	report.Phases = append(report.Phases, p1)

	// Phase 2: Idempotent undo replay (only if Phase 1 restored cleanly).
	p2Start := time.Now()
	p2 := PhaseResult{Phase: PhaseIdempotentUndoRepeat, Before: beforeCanon}
	if p1.Status != StatusPass {
		p2.Status = StatusSkip
		p2.Detail = "skipped because HAPPY_PATH_ROUNDTRIP did not pass"
	} else if _, replayErr := callGQL(cfg.Compensate); replayErr != nil {
		p2.Status = StatusFail
		p2.EffectClass = EffectLeftOver
		p2.Detail = fmt.Sprintf("idempotent undo replay failed closed: %v", replayErr)
		report.Leftovers = buildGraphQLLeftovers(toolName, "GRAPHQL_UNDO_REPLAY_ERROR", p2.Detail, nil)
	} else if postResp, postErr := callGQL(cfg.Probe); postErr != nil {
		p2.Status = StatusFail
		p2.EffectClass = EffectLeftOver
		p2.Detail = fmt.Sprintf("post-replay probe failed: %v", postErr)
		report.Leftovers = buildGraphQLLeftovers(toolName, "GRAPHQL_POST_PROBE_ERROR", p2.Detail, nil)
	} else {
		afterCanon, afterVal := ParseNormalizedState(string(postResp.Data), cfg.IgnoreFields)
		p2.After = afterCanon
		diffs, diffSummary := ComputeStateDiffs(beforeVal, afterVal, beforeCanon, afterCanon)
		if len(diffs) > 0 {
			p2.Status = StatusFail
			p2.EffectClass = EffectLeftOver
			p2.Detail = fmt.Sprintf("undo replay caused state drift: %s", diffSummary)
			report.Leftovers = buildGraphQLLeftovers(toolName, "GRAPHQL_REPLAY_DRIFT", p2.Detail, diffs)
		} else {
			p2.Status = StatusPass
			p2.EffectClass = EffectRestored
			p2.Detail = "repeated GraphQL undo remained idempotent with zero GraphQL errors"
		}
	}
	p2.DurationMs = time.Since(p2Start).Milliseconds()
	report.Phases = append(report.Phases, p2)

	report.finalize()
	return report, nil
}

func buildGraphQLLeftovers(target, reasonCode, detail string, diffs []leftovers.ResidualItem) *leftovers.Report {
	return &leftovers.Report{
		Target:        redact.Scrub(target),
		ReasonCode:    reasonCode,
		ResidualDiffs: diffs,
		Recommendations: []string{
			fmt.Sprintf("Inspect GraphQL endpoint errors and reconcile target state manually: %s", redact.Scrub(detail)),
		},
	}
}
