package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// loadEnvFile reads a minimal KEY=VALUE env file for verify/score subprocesses.
//
// Scope is deliberately small: blank lines and # comments are ignored, every
// other line must be KEY=VALUE with a valid environment variable name, and
// there is no quote processing or "export " prefix support. Parsing is
// atomic: one malformed line rejects the whole file before any subprocess
// starts, so a partial environment is never applied. Error messages name
// only the file and line number, never the line content, so secret values
// cannot leak into logs. When a key repeats, the last value wins.
// Variables already set in the real environment take precedence over the
// file, so CI secrets are never silently overridden.
func loadEnvFile(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("open env-file dir: %w", err)
	}
	data, readErr := root.ReadFile(filepath.Base(clean))
	_ = root.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read env-file %s: %w", path, readErr)
	}
	entries, err := parseEnvFile(path, data)
	if err != nil {
		return nil, err
	}
	return envFileEntriesForSubprocess(entries, os.LookupEnv), nil
}

// parseEnvFile validates the whole file and returns KEY=VALUE entries in
// first-seen key order, with the last value winning for duplicate keys.
func parseEnvFile(path string, data []byte) ([]string, error) {
	values := make(map[string]string)
	var order []string
	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !found || !validEnvKey(key) {
			return nil, fmt.Errorf("env-file %s: line %d: malformed line (expected KEY=VALUE)", path, i+1)
		}
		if _, seen := values[key]; !seen {
			order = append(order, key)
		}
		values[key] = strings.TrimSpace(value)
	}
	entries := make([]string, 0, len(order))
	for _, key := range order {
		entries = append(entries, key+"="+values[key])
	}
	return entries, nil
}

// envFileEntriesForSubprocess drops entries whose key is already set in the
// real environment: the environment wins over the file.
func envFileEntriesForSubprocess(entries []string, lookup func(string) (string, bool)) []string {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		key, _, _ := strings.Cut(entry, "=")
		if _, set := lookup(key); set {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func validEnvKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		isLetter := c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if i > 0 && !isLetter && !isDigit {
			return false
		}
	}
	return true
}
