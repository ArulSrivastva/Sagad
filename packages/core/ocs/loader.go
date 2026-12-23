package ocs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// LoadFile reads a YAML manifest file from disk.
func LoadFile(path string) ([]byte, error) {
	clean := filepath.Clean(path)
	data, err := os.ReadFile(clean)
	if err != nil {
		return nil, fmt.Errorf("ocs: read %s: %w", clean, err)
	}
	return data, nil
}

// decodeStrict decodes raw YAML into a Manifest rejecting any unknown fields
// or trailing YAML documents.
func decodeStrict(file string, raw []byte) (*Manifest, []ValidationError) {
	var m Manifest
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, []ValidationError{{
				File:    file,
				Code:    CodeYAMLParse,
				Message: "manifest file is empty",
			}}
		}
		code := CodeYAMLParse
		if strings.Contains(err.Error(), "not found in type") {
			code = CodeUnknownField
		}
		return nil, []ValidationError{{
			File:    file,
			Code:    code,
			Message: err.Error(),
		}}
	}

	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, []ValidationError{{
			File:    file,
			Code:    CodeYAMLParse,
			Message: "multiple YAML documents in a single manifest file are not permitted",
		}}
	}

	if m.Spec.InputSchema != nil {
		m.Spec.InputSchema = normalizeMap(m.Spec.InputSchema)
	}
	return &m, nil
}

// parseGenericYAML parses raw YAML into a JSON-compatible value tree suitable
// for JSON Schema Draft 2020-12 validation via jsonschema/v6.
func parseGenericYAML(raw []byte) (any, error) {
	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return normalizeValue(doc), nil
}

func normalizeValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return normalizeMap(val)
	case map[any]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[fmt.Sprint(k)] = normalizeValue(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = normalizeValue(item)
		}
		return out
	default:
		return val
	}
}

func normalizeMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = normalizeValue(v)
	}
	return out
}
