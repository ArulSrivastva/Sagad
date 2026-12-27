package verify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

const maxSubprocessOutputBytes = 1 << 20 // 1 MiB cap per stream

type cappedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if c.max <= 0 {
		return origLen, nil
	}
	rem := c.max - c.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = c.buf.Write(p[:rem])
			c.truncated = true
		} else {
			_, _ = c.buf.Write(p)
		}
	} else {
		c.truncated = true
	}
	return origLen, nil
}

func (c *cappedBuffer) String() string {
	s := c.buf.String()
	if c.truncated {
		s += "\n...[truncated]"
	}
	return s
}

// ParseNormalizedState decodes raw probe stdout using dec.UseNumber() to preserve
// exact int64/decimal precision (never float64), strips ignorePatterns (supporting
// top-level keys, nested dot-paths like "meta.request_id", and "*" wildcards
// like "items.*.etag"), and returns canonical JSON plus parsed value.
func ParseNormalizedState(raw string, ignorePatterns []string) (string, any) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err == nil {
		var trailing any
		if err2 := dec.Decode(&trailing); err2 == io.EOF {
			cleaned := stripIgnorePatterns(parsed, "$", ignorePatterns)
			canon, _ := json.Marshal(cleaned)
			return string(canon), cleaned
		}
	}
	return trimmed, trimmed
}

func stripIgnorePatterns(v any, curPath string, patterns []string) any {
	if len(patterns) == 0 || v == nil {
		return v
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			childPath := k
			if curPath != "" && curPath != "$" {
				childPath = curPath + "." + k
			}
			if shouldIgnorePath(k, childPath, patterns) {
				continue
			}
			out[k] = stripIgnorePatterns(val, childPath, patterns)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			childPath := fmt.Sprintf("%d", i)
			if curPath != "" && curPath != "$" {
				childPath = fmt.Sprintf("%s.%d", curPath, i)
			}
			out[i] = stripIgnorePatterns(item, childPath, patterns)
		}
		return out
	default:
		return v
	}
}

func shouldIgnorePath(leafKey, dotPath string, patterns []string) bool {
	for _, rawPat := range patterns {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			continue
		}
		pat = strings.TrimPrefix(pat, "$.")
		if !strings.Contains(pat, ".") {
			if pat == leafKey {
				return true
			}
			continue
		}
		if matchWildcardDotPath(strings.Split(dotPath, "."), strings.Split(pat, ".")) {
			return true
		}
	}
	return false
}

func matchWildcardDotPath(pathSegs, patSegs []string) bool {
	if len(pathSegs) != len(patSegs) {
		return false
	}
	for i := range patSegs {
		if patSegs[i] == "*" {
			continue
		}
		if pathSegs[i] != patSegs[i] {
			return false
		}
	}
	return true
}

// ComputeStateDiffs computes exact, sorted JSON-path differences between wantVal and gotVal.
func ComputeStateDiffs(wantVal, gotVal any, wantRaw, gotRaw string) ([]leftovers.ResidualItem, string) {
	var diffs []leftovers.ResidualItem
	diffValues("$", wantVal, gotVal, &diffs)
	sort.Slice(diffs, func(i, j int) bool { return diffs[i].Path < diffs[j].Path })
	if len(diffs) == 0 {
		if wantRaw != gotRaw {
			item := leftovers.ResidualItem{
				Path: "$",
				Want: redact.Scrub(wantRaw),
				Got:  redact.Scrub(gotRaw),
			}
			return []leftovers.ResidualItem{item}, fmt.Sprintf("$: want %s, got %s", item.Want, item.Got)
		}
		return nil, ""
	}
	parts := make([]string, 0, len(diffs))
	for _, d := range diffs {
		parts = append(parts, fmt.Sprintf("%s: want %s, got %s", d.Path, d.Want, d.Got))
	}
	return diffs, strings.Join(parts, "; ")
}

func diffValues(path string, wantV, gotV any, out *[]leftovers.ResidualItem) {
	wm, wok := wantV.(map[string]any)
	gm, gok := gotV.(map[string]any)
	if wok && gok {
		keys := map[string]bool{}
		for k := range wm {
			keys[k] = true
		}
		for k := range gm {
			keys[k] = true
		}
		for k := range keys {
			childPath := path + "." + k
			wv, wHas := wm[k]
			gv, gHas := gm[k]
			if !wHas {
				*out = append(*out, leftovers.ResidualItem{Path: childPath, Want: "<absent>", Got: formatCanonicalScalar(gv)})
				continue
			}
			if !gHas {
				*out = append(*out, leftovers.ResidualItem{Path: childPath, Want: formatCanonicalScalar(wv), Got: "<absent>"})
				continue
			}
			diffValues(childPath, wv, gv, out)
		}
		return
	}

	wa, waok := wantV.([]any)
	ga, gaok := gotV.([]any)
	if waok && gaok {
		maxLen := len(wa)
		if len(ga) > maxLen {
			maxLen = len(ga)
		}
		for i := 0; i < maxLen; i++ {
			childPath := fmt.Sprintf("%s[%d]", path, i)
			if i >= len(wa) {
				*out = append(*out, leftovers.ResidualItem{Path: childPath, Want: "<absent>", Got: formatCanonicalScalar(ga[i])})
				continue
			}
			if i >= len(ga) {
				*out = append(*out, leftovers.ResidualItem{Path: childPath, Want: formatCanonicalScalar(wa[i]), Got: "<absent>"})
				continue
			}
			diffValues(childPath, wa[i], ga[i], out)
		}
		return
	}

	if wn, wNum := wantV.(json.Number); wNum {
		if gn, gNum := gotV.(json.Number); gNum {
			if wn.String() != gn.String() {
				*out = append(*out, leftovers.ResidualItem{Path: path, Want: wn.String(), Got: gn.String()})
			}
			return
		}
	}

	ws := formatCanonicalScalar(wantV)
	gs := formatCanonicalScalar(gotV)
	if ws != gs {
		*out = append(*out, leftovers.ResidualItem{Path: path, Want: ws, Got: gs})
	}
}

func formatCanonicalScalar(v any) string {
	if v == nil {
		return "null"
	}
	if n, ok := v.(json.Number); ok {
		return n.String()
	}
	b, err := json.Marshal(v)
	if err != nil {
		return redact.Scrub(fmt.Sprint(v))
	}
	return redact.Scrub(string(b))
}
