package runner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"text/template"
)

// TxMeta holds immutable saga transaction identifiers exposed to OCS templates.
type TxMeta struct {
	RunID                    string
	StepID                   string
	StepSeq                  int
	ForwardIdempotencyKey    string
	CompensateIdempotencyKey string
}

// SecretData exposes resolved credentials strictly inside outbound driver requests.
type SecretData struct {
	Value string
}

// TemplateContext provides the scoped variables accessible during template rendering.
type TemplateContext struct {
	Input     map[string]any
	Preflight map[string]any
	Forward   map[string]any
	Tx        TxMeta
	Secret    SecretData
}

// safeFuncMap registers the custom functions allowed by ocs.validator. The
// allowlisted ne comparison is a text/template builtin and needs no entry.
func safeFuncMap() template.FuncMap {
	return template.FuncMap{
		"urlquery": url.QueryEscape,
		"json": func(v any) (string, error) {
			b, err := json.Marshal(v)
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
		"printf": fmt.Sprintf,
	}
}

// RenderTemplate renders tmplStr using missingkey=error and the restricted allowlist.
func RenderTemplate(tmplStr string, data TemplateContext) (string, error) {
	if !strings.Contains(tmplStr, "{{") && !strings.Contains(tmplStr, "}}") {
		return tmplStr, nil
	}
	tmpl, err := template.New("ocs").Funcs(safeFuncMap()).Option("missingkey=error").Parse(tmplStr)
	if err != nil {
		return "", fmt.Errorf("runner: parse template: %w", err)
	}
	ctxMap := map[string]any{
		"input":     nonNilMap(data.Input),
		"preflight": nonNilMap(data.Preflight),
		"forward":   nonNilMap(data.Forward),
		"tx": map[string]any{
			"run_id":                     data.Tx.RunID,
			"step_id":                    data.Tx.StepID,
			"step_seq":                   data.Tx.StepSeq,
			"forward_idempotency_key":    data.Tx.ForwardIdempotencyKey,
			"compensate_idempotency_key": data.Tx.CompensateIdempotencyKey,
		},
		"secret": map[string]any{
			"value": data.Secret.Value,
		},
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, ctxMap); err != nil {
		return "", fmt.Errorf("runner: execute template: %w", err)
	}
	return buf.String(), nil
}

// ExtractDotPath resolves a JSONPath-style lookup (e.g., "$.field.nested") against data.
func ExtractDotPath(data map[string]any, path string) (any, error) {
	if data == nil {
		return nil, fmt.Errorf("runner: cannot extract %q from nil map", path)
	}
	trimmed := strings.TrimSpace(path)
	if strings.HasPrefix(trimmed, "$.") {
		trimmed = trimmed[2:]
	} else if strings.HasPrefix(trimmed, ".") {
		trimmed = trimmed[1:]
	}
	if trimmed == "" {
		return nil, errors.New("runner: empty extraction path")
	}
	parts := strings.Split(trimmed, ".")
	var curr any = data
	for _, part := range parts {
		keyPart, indices, parseErr := parsePathSegment(part)
		if parseErr != nil {
			return nil, fmt.Errorf("runner: path %q: %w", path, parseErr)
		}
		if keyPart != "" {
			obj, ok := curr.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("runner: path %q traversed non-object at %q", path, keyPart)
			}
			next, ok := obj[keyPart]
			if !ok {
				return nil, fmt.Errorf("runner: path %q missing key %q", path, keyPart)
			}
			curr = next
		}
		for _, idx := range indices {
			arr, ok := curr.([]any)
			if !ok {
				return nil, fmt.Errorf("runner: path %q indexed non-array at %q", path, part)
			}
			if idx < 0 || idx >= len(arr) {
				return nil, fmt.Errorf("runner: path %q index %d out of bounds (len=%d)", path, idx, len(arr))
			}
			curr = arr[idx]
		}
	}
	return curr, nil
}

func parsePathSegment(seg string) (string, []int, error) {
	brIdx := strings.IndexByte(seg, '[')
	if brIdx < 0 {
		return seg, nil, nil
	}
	keyPart := seg[:brIdx]
	rest := seg[brIdx:]
	var indices []int
	for len(rest) > 0 {
		if !strings.HasPrefix(rest, "[") {
			return "", nil, fmt.Errorf("invalid bracket syntax in %q", seg)
		}
		end := strings.IndexByte(rest, ']')
		if end <= 1 {
			return "", nil, fmt.Errorf("invalid index in %q", seg)
		}
		idx, err := strconv.Atoi(rest[1:end])
		if err != nil || idx < 0 {
			return "", nil, fmt.Errorf("invalid array index in %q", seg)
		}
		indices = append(indices, idx)
		rest = rest[end+1:]
	}
	return keyPart, indices, nil
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}
