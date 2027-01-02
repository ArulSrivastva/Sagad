package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
)

// extractDriftDriver passes every operation to the wrapped driver and checks
// each declared extract path against the response the target actually sent.
// The drivers themselves skip a path that does not resolve, so without this a
// renamed or retyped field goes unnoticed.
type extractDriftDriver struct {
	runner.Driver

	mu       sync.Mutex
	findings []string
}

func (d *extractDriftDriver) ExecutePreflight(ctx context.Context, req runner.ExecRequest) (*runner.ExecResult, error) {
	res, err := d.Driver.ExecutePreflight(ctx, req)
	d.check("preflight", req.Operation, res)
	return res, err
}

func (d *extractDriftDriver) ExecuteForward(ctx context.Context, req runner.ExecRequest) (*runner.ExecResult, error) {
	res, err := d.Driver.ExecuteForward(ctx, req)
	d.check("forward", req.Operation, res)
	return res, err
}

func (d *extractDriftDriver) ExecuteCompensate(ctx context.Context, req runner.ExecRequest) (*runner.ExecResult, error) {
	res, err := d.Driver.ExecuteCompensate(ctx, req)
	d.check("compensate", req.Operation, res)
	return res, err
}

func (d *extractDriftDriver) check(step string, op *ocs.Operation, res *runner.ExecResult) {
	if op == nil || res == nil || len(op.Extract) == 0 {
		return
	}
	var body map[string]any
	dec := json.NewDecoder(bytes.NewReader(res.RawBody))
	dec.UseNumber()
	// An undecodable body with extract paths already fails the operation; an
	// empty one leaves body nil, so every path is reported.
	_ = dec.Decode(&body)

	d.mu.Lock()
	defer d.mu.Unlock()
	for key, path := range op.Extract {
		var finding string
		val, err := runner.ExtractDotPath(body, path)
		switch {
		case err != nil:
			// An empty or null list has no element to hold the field, which is not drift.
			if indexesEmptyList(body, path) {
				continue
			}
			finding = fmt.Sprintf("%s.extract.%s (%s): %s", step, key, path, strings.TrimPrefix(err.Error(), "runner: "))
		case op.ExtractTypes[key] != "" && jsonType(val) != op.ExtractTypes[key]:
			finding = fmt.Sprintf("%s.extract.%s (%s): expected %s, found %s", step, key, path, op.ExtractTypes[key], jsonType(val))
		default:
			continue
		}
		if !slices.Contains(d.findings, finding) {
			d.findings = append(d.findings, finding)
		}
	}
}

// indexesEmptyList reports whether path fails only because it indexes a list
// that is empty or null.
func indexesEmptyList(body map[string]any, path string) bool {
	for i := 0; i < len(path); i++ {
		if path[i] != '[' {
			continue
		}
		if v, err := runner.ExtractDotPath(body, path[:i]); err == nil {
			if list, ok := v.([]any); (ok && len(list) == 0) || v == nil {
				return true
			}
		}
	}
	return false
}

func jsonType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number, float64:
		return "number"
	case []any:
		return "array"
	default:
		return "object"
	}
}

// report appends a failing EXTRACT_SCHEMA_DRIFT phase if any path drifted.
func (d *extractDriftDriver) report(r *Report) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.findings) == 0 {
		return
	}
	slices.Sort(d.findings)
	r.Phases = append(r.Phases, PhaseResult{
		Phase:  PhaseExtractSchemaDrift,
		Status: StatusFail,
		Detail: strings.Join(d.findings, "; "),
	})
}
