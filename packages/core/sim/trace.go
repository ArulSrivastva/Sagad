package sim

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// TraceCall represents a single agent tool call in a JSONL replay trace.
type TraceCall struct {
	Tool  string         `json:"tool"`
	Input map[string]any `json:"input"`
}

// LoadTraceFile reads a JSONL file of tool calls. Blank lines are skipped.
func LoadTraceFile(path string) ([]TraceCall, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("sim: read trace %s: %w", path, err)
	}
	return ParseTraceJSONL(data)
}

// ParseTraceJSONL parses JSONL bytes into ordered TraceCall entries.
func ParseTraceJSONL(data []byte) ([]TraceCall, error) {
	var calls []TraceCall
	sc := bufio.NewScanner(bytes.NewReader(data))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var tc TraceCall
		if err := json.Unmarshal([]byte(line), &tc); err != nil {
			return nil, fmt.Errorf("sim: parse trace line %d: %w", lineNo, err)
		}
		if tc.Tool == "" {
			return nil, fmt.Errorf("sim: trace line %d missing required field \"tool\"", lineNo)
		}
		if tc.Input == nil {
			tc.Input = make(map[string]any)
		}
		calls = append(calls, tc)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("sim: scan trace: %w", err)
	}
	return calls, nil
}

// LoadSeedFile loads an optional initial overlay seed map (resourceKey -> field -> value).
func LoadSeedFile(path string) (map[string]map[string]any, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("sim: read seed %s: %w", path, err)
	}
	var seed map[string]map[string]any
	if err := json.Unmarshal(data, &seed); err != nil {
		return nil, fmt.Errorf("sim: parse seed %s: %w", path, err)
	}
	return seed, nil
}
