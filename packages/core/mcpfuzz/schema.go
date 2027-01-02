package mcpfuzz

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math/rand"
	"sort"
	"strings"
)

// Case is one generated fuzz input for a tool.
type Case struct {
	Tool      string         `json:"tool"`
	Kind      string         `json:"kind"`
	Field     string         `json:"field,omitempty"`
	Arguments map[string]any `json:"arguments"`
}

type mutation struct {
	kind  string
	field string
	apply func(args map[string]any)
}

// GenerateCases builds deterministic boundary cases from one MCP input schema.
// The same seed and schema always produce the same ordered case list.
func GenerateCases(schema map[string]any, toolName string, seed int64, limit int) []Case {
	if limit <= 0 {
		return nil
	}
	base := baseArguments(schema)
	props := schemaProperties(schema)
	required := schemaRequired(schema)

	var muts []mutation
	propNames := make([]string, 0, len(props))
	for name := range props {
		propNames = append(propNames, name)
	}
	sort.Strings(propNames)

	for _, name := range propNames {
		prop := props[name]
		typ := schemaType(prop)
		switch typ {
		case "string":
			muts = append(muts,
				fieldMutation("empty_string", name, func(a map[string]any) { a[name] = "" }),
				fieldMutation("unicode", name, func(a map[string]any) { a[name] = "\u0000\u200b\U0001f4b3\U0001f680\u6e2c\u8bd5" }),
				fieldMutation("oversized_string", name, func(a map[string]any) { a[name] = strings.Repeat("a", 4097) }),
				fieldMutation("wrong_type", name, func(a map[string]any) { a[name] = map[string]any{"unexpected": true} }),
			)
		case "integer", "number":
			muts = append(muts,
				fieldMutation("oversized_number", name, func(a map[string]any) { a[name] = float64(1e30) }),
				fieldMutation("negative_number", name, func(a map[string]any) { a[name] = -1 }),
				fieldMutation("zero_number", name, func(a map[string]any) { a[name] = 0 }),
				fieldMutation("wrong_type", name, func(a map[string]any) { a[name] = "not-a-number" }),
			)
		case "boolean":
			muts = append(muts, fieldMutation("wrong_type", name, func(a map[string]any) { a[name] = "yes" }))
		case "array":
			muts = append(muts,
				fieldMutation("wrong_type", name, func(a map[string]any) { a[name] = "not-an-array" }),
				fieldMutation("empty_array", name, func(a map[string]any) { a[name] = []any{} }),
			)
		case "object":
			muts = append(muts,
				fieldMutation("wrong_type", name, func(a map[string]any) { a[name] = "not-an-object" }),
				fieldMutation("empty_object", name, func(a map[string]any) { a[name] = map[string]any{} }),
			)
		default:
			muts = append(muts, fieldMutation("null_value", name, func(a map[string]any) { a[name] = nil }))
		}
	}
	for _, name := range propNames {
		name := name
		if required[name] {
			muts = append(muts, mutation{
				kind:  "missing_required",
				field: name,
				apply: func(a map[string]any) { delete(a, name) },
			})
		} else {
			muts = append(muts, mutation{
				kind:  "missing_optional",
				field: name,
				apply: func(a map[string]any) { delete(a, name) },
			})
		}
	}
	muts = append(muts, mutation{
		kind:  "extra_unknown_field",
		field: "fuzz_unknown_field",
		apply: func(a map[string]any) { a["fuzz_unknown_field"] = "unexpected" },
	})

	rng := rand.New(rand.NewSource(toolSeed(seed, toolName)))
	rng.Shuffle(len(muts), func(i, j int) { muts[i], muts[j] = muts[j], muts[i] })

	cases := make([]Case, 0, limit)
	seen := make(map[string]bool)
	for _, m := range muts {
		if len(cases) >= limit {
			break
		}
		key := m.kind + ":" + m.field
		if seen[key] {
			continue
		}
		seen[key] = true
		args := cloneArgs(base)
		m.apply(args)
		cases = append(cases, Case{
			Tool:      toolName,
			Kind:      m.kind,
			Field:     m.field,
			Arguments: args,
		})
	}
	return cases
}

func fieldMutation(kind, field string, apply func(map[string]any)) mutation {
	return mutation{kind: kind, field: field, apply: apply}
}

func toolSeed(seed int64, tool string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(tool))
	return seed ^ int64(h.Sum64())
}

func schemaProperties(schema map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	raw, ok := schema["properties"].(map[string]any)
	if !ok {
		return out
	}
	for name, val := range raw {
		if prop, ok := val.(map[string]any); ok {
			out[name] = prop
		}
	}
	return out
}

func schemaRequired(schema map[string]any) map[string]bool {
	out := map[string]bool{}
	raw, ok := schema["required"].([]any)
	if !ok {
		return out
	}
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out[s] = true
		}
	}
	return out
}

func schemaType(prop map[string]any) string {
	switch t := prop["type"].(type) {
	case string:
		return t
	case []any:
		for _, v := range t {
			if s, ok := v.(string); ok && s != "null" {
				return s
			}
		}
	}
	return ""
}

func baseArguments(schema map[string]any) map[string]any {
	args := map[string]any{}
	for name, prop := range schemaProperties(schema) {
		args[name] = sampleValue(prop)
	}
	return args
}

func sampleValue(prop map[string]any) any {
	if enum, ok := prop["enum"].([]any); ok && len(enum) > 0 {
		return cloneValue(enum[0])
	}
	switch schemaType(prop) {
	case "string":
		return "sample"
	case "integer", "number":
		if min, ok := prop["minimum"].(json.Number); ok {
			if f, err := min.Float64(); err == nil {
				return f
			}
		}
		if min, ok := prop["minimum"].(float64); ok {
			return min
		}
		return 1
	case "boolean":
		return true
	case "array":
		return []any{}
	case "object":
		return map[string]any{}
	default:
		return nil
	}
}

func cloneValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = cloneValue(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = cloneValue(val)
		}
		return out
	default:
		return v
	}
}

func cloneArgs(args map[string]any) map[string]any {
	out := make(map[string]any, len(args)+1)
	for k, v := range args {
		out[k] = cloneValue(v)
	}
	return out
}

func caseID(c Case) string {
	return fmt.Sprintf("%s:%s:%s", c.Tool, c.Kind, c.Field)
}
