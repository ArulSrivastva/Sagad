package ocs

import "strings"

// PreflightNeedsForwardOutput reports whether op references any .forward.* field,
// meaning it is a transaction/create-scoped probe that can only render after forward runs.
func PreflightNeedsForwardOutput(op *Operation) bool {
	return len(ReferencedForwardKeys(op)) > 0
}

// ReferencedForwardKeys returns the distinct .forward.<key> identifiers referenced by op.
func ReferencedForwardKeys(op *Operation) []string {
	if op == nil {
		return nil
	}
	sources := []string{op.URL, op.BodyTemplate}
	sources = append(sources, op.Params...)
	for _, v := range op.Headers {
		sources = append(sources, v)
	}
	seen := make(map[string]bool)
	var keys []string
	for _, src := range sources {
		rest := src
		for {
			idx := strings.Index(rest, ".forward.")
			if idx < 0 {
				break
			}
			rest = rest[idx+len(".forward."):]
			end := 0
			for end < len(rest) {
				c := rest[end]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
					end++
					continue
				}
				break
			}
			if end > 0 {
				k := rest[:end]
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
				rest = rest[end:]
			}
		}
	}
	return keys
}

// HasRequiredForwardKeys reports whether fwd contains non-empty values for every
// .forward.<key> referenced by op.
func HasRequiredForwardKeys(op *Operation, fwd map[string]any) bool {
	if len(fwd) == 0 {
		return false
	}
	for _, k := range ReferencedForwardKeys(op) {
		v, ok := fwd[k]
		if !ok || v == nil {
			return false
		}
		if s, isStr := v.(string); isStr && s == "" {
			return false
		}
	}
	return true
}
