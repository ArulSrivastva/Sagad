// Package redact provides centralized, zero-dependency secret scrubbing across
// all Sagad outputs (CLI scorecards, JSON/JUnit reports, Leftovers Reports,
// watch-only SQLite logs, and GitHub PR comments).
package redact

import (
	"os"
	"regexp"
	"sort"
	"strings"
)

// Marker is the canonical replacement token emitted for scrubbed secrets.
const Marker = "[REDACTED]"

var tokenPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,}`),
	regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/=]{4,}`),
	regexp.MustCompile(`(?im)(Authorization\s*[:=]\s*)([^\r\n"']+)`),
	regexp.MustCompile(`\bsk_(?:live|test)_[A-Za-z0-9_-]{4,}`),
	regexp.MustCompile(`\brk_(?:live|test)_[A-Za-z0-9_-]{4,}`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9_-]{10,}`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{10,}`),
	regexp.MustCompile(`\bxox[bp]-[A-Za-z0-9-]{8,}`),
	regexp.MustCompile(`postgres(?:ql)?://[^\s"'\\]+`),
}

var sensitiveQueryPattern = regexp.MustCompile(
	`(?i)(^|[?&])((?:x-api-key|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|authorization|password|passwd|secret|token|auth|signature|sig|credential))=([^&#]*)`,
)

var defaultSensitiveEnvKeys = []string{
	"SAGAD_STRIPE_TEST_KEY",
	"STRIPE_TEST_KEY",
	"GITHUB_TOKEN",
	"GH_TOKEN",
	"SAGAD_AGENT_TOKEN",
	"SAGAD_OPERATOR_TOKEN",
	"SAGAD_AUDIT_KEY",
	"SAGAD_GATE_WEBHOOK_SECRET",
	"LINEAR_API_KEY",
	"SLACK_BOT_TOKEN",
}

// Scrub replaces common credential patterns and raw values of sensitive environment
// variables inside s with "[REDACTED]".
func Scrub(s string, extraSecrets ...string) string {
	if s == "" {
		return ""
	}
	out := s
	out = sensitiveQueryPattern.ReplaceAllString(out, "${1}${2}="+Marker)
	// Scrub explicit literal secrets and env var secrets longest-first to avoid
	// partial prefix leaks.
	literals := collectSensitiveValues(extraSecrets)
	for _, lit := range literals {
		out = strings.ReplaceAll(out, lit, Marker)
	}
	for i, re := range tokenPatterns {
		if i == 2 {
			// Preserve "Authorization: " label while redacting value.
			out = re.ReplaceAllString(out, "${1}"+Marker)
			continue
		}
		out = re.ReplaceAllString(out, Marker)
	}
	return out
}

// ScrubBytes applies Scrub to a byte slice.
func ScrubBytes(data []byte, extraSecrets ...string) []byte {
	if len(data) == 0 {
		return data
	}
	return []byte(Scrub(string(data), extraSecrets...))
}

// ScrubAny recursively scrubs strings inside nested maps and slices.
func ScrubAny(v any, extraSecrets ...string) any {
	switch x := v.(type) {
	case string:
		return Scrub(x, extraSecrets...)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = ScrubAny(item, extraSecrets...)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if isSensitiveKeyName(k) {
				out[k] = Marker
				continue
			}
			out[k] = ScrubAny(val, extraSecrets...)
		}
		return out
	default:
		return v
	}
}

func isSensitiveKeyName(k string) bool {
	lower := strings.ToLower(strings.TrimSpace(k))
	return lower == "authorization" || lower == "x-api-key" || lower == "api_key" ||
		lower == "token" || lower == "secret" || lower == "password"
}

func collectSensitiveValues(extra []string) []string {
	seen := map[string]bool{}
	var vals []string
	add := func(v string) {
		trimmed := strings.TrimSpace(v)
		if len(trimmed) < 6 || seen[trimmed] {
			return
		}
		seen[trimmed] = true
		vals = append(vals, trimmed)
	}
	for _, s := range extra {
		add(s)
	}
	for _, k := range defaultSensitiveEnvKeys {
		add(os.Getenv(k))
	}
	for _, kv := range os.Environ() {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) != 2 {
			continue
		}
		name := parts[0]
		if strings.HasPrefix(name, "SAGAD_SECRET_") || strings.HasSuffix(name, "_TOKEN") || strings.HasSuffix(name, "_SECRET") {
			add(parts[1])
		}
	}
	sort.Slice(vals, func(i, j int) bool { return len(vals[i]) > len(vals[j]) })
	return vals
}
