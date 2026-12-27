package audit

import (
	"encoding/json"
	"regexp"
	"strings"
)

const redactedMarker = "[REDACTED]"

var secretScrubPatterns = []*regexp.Regexp{
	regexp.MustCompile(`Bearer\s+[A-Za-z0-9._~+/=-]+`),
	regexp.MustCompile(`sk_(live|test)_[A-Za-z0-9]+`),
	regexp.MustCompile(`rk_(live|test)_[A-Za-z0-9]+`),
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`postgres(?:ql)?://[^\s"'\\]+`),
}

// RedactPayload replaces JSON leaf values matching manifest spec.audit.redactFields
// (e.g., "$.headers.Authorization", "$.input.card_number") with "[REDACTED]" prior
// to canonical serialization. Header key comparisons are case-insensitive.
func RedactPayload(rawJSON []byte, redactPaths []string) ([]byte, error) {
	if len(rawJSON) == 0 {
		return []byte("{}"), nil
	}
	var root any
	if err := json.Unmarshal(rawJSON, &root); err != nil {
		// If payload is not valid JSON, still return it so ScrubSecrets runs downstream.
		return rawJSON, err
	}
	if len(redactPaths) == 0 {
		return rawJSON, nil
	}
	for _, p := range redactPaths {
		trimmed := strings.TrimSpace(p)
		if !strings.HasPrefix(trimmed, "$.") {
			continue
		}
		segments := strings.Split(trimmed[2:], ".")
		if len(segments) == 0 {
			continue
		}
		redactAtPath(root, segments)
	}
	return json.Marshal(root)
}

func redactAtPath(node any, segments []string) {
	obj, ok := node.(map[string]any)
	if !ok || len(segments) == 0 {
		return
	}
	target := segments[0]
	for k, v := range obj {
		if !strings.EqualFold(k, target) {
			continue
		}
		if len(segments) == 1 {
			obj[k] = redactedMarker
			continue
		}
		redactAtPath(v, segments[1:])
	}
}

// ScrubSecrets defensively replaces common secret token patterns inside serialized
// JSON or error strings with "[REDACTED]".
func ScrubSecrets(data []byte) []byte {
	out := data
	for _, re := range secretScrubPatterns {
		out = re.ReplaceAll(out, []byte(redactedMarker))
	}
	return out
}
