// Package sim implements shadow execution overlays, trace simulation, and deterministic blast-radius fuzzing.
package sim

import (
	"encoding/json"
	"sort"
	"sync"
)

// OverlayDiffEntry captures a single mutated field between base and current overlay state.
type OverlayDiffEntry struct {
	ResourceKey string `json:"resource_key"`
	Field       string `json:"field"`
	Before      any    `json:"before"`
	After       any    `json:"after"`
}

// StateOverlay is a thread-safe Copy-on-Write in-memory resource state map
// used by ShadowEngine and Fuzzer without touching live external systems.
type StateOverlay struct {
	mu      sync.RWMutex
	base    map[string]map[string]any
	current map[string]map[string]any
}

// NewStateOverlay creates an empty Copy-on-Write StateOverlay.
func NewStateOverlay() *StateOverlay {
	return &StateOverlay{
		base:    make(map[string]map[string]any),
		current: make(map[string]map[string]any),
	}
}

// Seed initializes both the baseline snapshot and current state for a resource field.
func (o *StateOverlay) Seed(key, field string, value any) {
	o.mu.Lock()
	defer o.mu.Unlock()
	setNested(o.base, key, field, cloneValue(value))
	setNested(o.current, key, field, cloneValue(value))
}

// Get retrieves the current value for (key, field) along with whether it exists.
func (o *StateOverlay) Get(key, field string) (any, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	fields, ok := o.current[key]
	if !ok {
		return nil, false
	}
	v, ok := fields[field]
	return cloneValue(v), ok
}

// Set writes a value into the current overlay layer without modifying the base snapshot.
func (o *StateOverlay) Set(key, field string, value any) {
	o.mu.Lock()
	defer o.mu.Unlock()
	setNested(o.current, key, field, cloneValue(value))
}

// CompareAndSwap atomically updates (key, field) to next only when the current value
// equals expected (canonical JSON equality). Returns false on drift mismatch.
func (o *StateOverlay) CompareAndSwap(key, field string, expected, next any) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	var curr any
	if fields, ok := o.current[key]; ok {
		curr = fields[field]
	}
	if !valuesEqual(curr, expected) {
		return false
	}
	setNested(o.current, key, field, cloneValue(next))
	return true
}

// Snapshot returns a deep copy of the current overlay state.
func (o *StateOverlay) Snapshot() map[string]map[string]any {
	o.mu.RLock()
	defer o.mu.RUnlock()
	out := make(map[string]map[string]any, len(o.current))
	for k, fields := range o.current {
		cp := make(map[string]any, len(fields))
		for f, v := range fields {
			cp[f] = cloneValue(v)
		}
		out[k] = cp
	}
	return out
}

// Diff returns deterministically sorted entries where current differs from base.
func (o *StateOverlay) Diff() []OverlayDiffEntry {
	o.mu.RLock()
	defer o.mu.RUnlock()

	keys := make(map[string]bool)
	for k := range o.base {
		keys[k] = true
	}
	for k := range o.current {
		keys[k] = true
	}
	sortedKeys := make([]string, 0, len(keys))
	for k := range keys {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Strings(sortedKeys)

	var entries []OverlayDiffEntry
	for _, k := range sortedKeys {
		fieldSet := make(map[string]bool)
		for f := range o.base[k] {
			fieldSet[f] = true
		}
		for f := range o.current[k] {
			fieldSet[f] = true
		}
		sortedFields := make([]string, 0, len(fieldSet))
		for f := range fieldSet {
			sortedFields = append(sortedFields, f)
		}
		sort.Strings(sortedFields)

		for _, f := range sortedFields {
			before := o.base[k][f]
			after := o.current[k][f]
			if !valuesEqual(before, after) {
				entries = append(entries, OverlayDiffEntry{
					ResourceKey: k,
					Field:       f,
					Before:      cloneValue(before),
					After:       cloneValue(after),
				})
			}
		}
	}
	return entries
}

func setNested(m map[string]map[string]any, key, field string, val any) {
	fields, ok := m[key]
	if !ok {
		fields = make(map[string]any)
		m[key] = fields
	}
	fields[field] = val
}

func valuesEqual(a, b any) bool {
	ab, aErr := json.Marshal(a)
	bb, bErr := json.Marshal(b)
	if aErr != nil || bErr != nil {
		return false
	}
	return string(ab) == string(bb)
}

func cloneValue(v any) any {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return v
	}
	return out
}
