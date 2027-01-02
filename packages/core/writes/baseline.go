package writes

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// BuildBaseline constructs a Baseline from normalized writes with deterministic sorting.
func BuildBaseline(name, catalogHash string, norm []NormalizedWrite, opts NormalizeOptions) Baseline {
	summary := make(map[string]int)
	for _, w := range norm {
		summary[w.Table+" "+strings.ToLower(w.Op)]++
	}
	ignoreCols := slices.Clone(opts.IgnoreCols)
	maskCols := slices.Clone(opts.MaskCols)
	sort.Strings(ignoreCols)
	sort.Strings(maskCols)
	return Baseline{
		Name:        redact.Scrub(name),
		CatalogHash: catalogHash,
		IgnoreCols:  ignoreCols,
		MaskCols:    maskCols,
		Writes:      norm,
		Summary:     summary,
		RecordedAt:  time.Now().UTC().Format(time.RFC3339),
	}
}

// SaveBaseline writes a Baseline as deterministic indented JSON.
func SaveBaseline(path string, b Baseline) error {
	clean := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(clean), 0o750); err != nil {
		return fmt.Errorf("writes: create baseline dir: %w", err)
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("writes: marshal baseline: %w", err)
	}
	return os.WriteFile(clean, append(data, '\n'), 0o600)
}

// LoadBaseline reads a Baseline JSON file.
func LoadBaseline(path string) (Baseline, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return Baseline{}, fmt.Errorf("writes: open baseline dir: %w", err)
	}
	raw, readErr := root.ReadFile(filepath.Base(clean))
	_ = root.Close()
	if readErr != nil {
		return Baseline{}, fmt.Errorf("writes: read baseline %s: %w", path, readErr)
	}
	var b Baseline
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&b); err != nil {
		return Baseline{}, fmt.Errorf("writes: parse baseline %s: %w", path, err)
	}
	return b, nil
}

// Compare compares candidate normalized writes against an approved baseline.
// Empty journals and catalog changes always return UNVERIFIED (never PASS).
// When fault is non-empty (e.g., "lost-response"), extra or mismatched writes
// return FAIL instead of CHANGED.
func Compare(base Baseline, seen []NormalizedWrite, catalogChanged bool, fault string) CheckResult {
	res := CheckResult{
		Name:     base.Name,
		Fault:    fault,
		Expected: len(base.Writes),
		Seen:     len(seen),
		Caveat:   defaultCaveat,
		Writes:   seen,
	}

	if catalogChanged {
		res.Verdict = VerdictUnverified
		res.Reason = "database table catalog changed during run (DDL or new table created)"
		return res
	}
	if len(seen) == 0 {
		res.Verdict = VerdictUnverified
		res.Reason = "no writes were captured in sagad_writes.journal (tool may have written outside watched database)"
		return res
	}

	expCounts := countByTableOp(base.Writes)
	seenCounts := countByTableOp(seen)
	allKeys := make(map[string]bool, len(expCounts)+len(seenCounts))
	for k := range expCounts {
		allKeys[k] = true
	}
	for k := range seenCounts {
		allKeys[k] = true
	}
	keys := make([]string, 0, len(allKeys))
	for k := range allKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ec, sc := expCounts[k], seenCounts[k]
		if ec != sc {
			parts := strings.SplitN(k, " ", 2)
			tbl, op := parts[0], ""
			if len(parts) == 2 {
				op = parts[1]
			}
			res.CountDiffs = append(res.CountDiffs, WriteCountDiff{
				Table:    tbl,
				Op:       op,
				Expected: ec,
				Seen:     sc,
			})
		}
	}

	expSig := multiset(base.Writes)
	seenSig := multiset(seen)
	for i, w := range seen {
		sig := writeSig(w)
		if expSig[sig] > 0 {
			expSig[sig]--
		} else {
			res.Added = append(res.Added, seen[i])
		}
	}
	for i, w := range base.Writes {
		sig := writeSig(w)
		if seenSig[sig] > 0 {
			seenSig[sig]--
		} else {
			res.Removed = append(res.Removed, base.Writes[i])
		}
	}

	if len(res.CountDiffs) == 0 && len(res.Added) == 0 && len(res.Removed) == 0 {
		res.Verdict = VerdictPass
		return res
	}

	if fault != "" {
		res.Verdict = VerdictFail
		res.Reason = fmt.Sprintf("fault %q produced writes differing from baseline (%d expected, %d seen)", fault, len(base.Writes), len(seen))
		return res
	}
	res.Verdict = VerdictChanged
	res.Reason = fmt.Sprintf("writes differ from approved baseline (%d expected, %d seen)", len(base.Writes), len(seen))
	return res
}

func countByTableOp(ws []NormalizedWrite) map[string]int {
	m := make(map[string]int)
	for _, w := range ws {
		m[w.Table+" "+strings.ToLower(w.Op)]++
	}
	return m
}

func multiset(ws []NormalizedWrite) map[string]int {
	m := make(map[string]int, len(ws))
	for _, w := range ws {
		m[writeSig(w)]++
	}
	return m
}

func writeSig(w NormalizedWrite) string {
	b, _ := json.Marshal(w)
	return string(b)
}

// FormatJSON renders CheckResult as indented JSON.
func (r *CheckResult) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// FormatText renders a concise, scannable terminal verdict.
func (r *CheckResult) FormatText() string {
	var b strings.Builder
	if r.Fault != "" {
		fmt.Fprintf(&b, "%s (%s, fault=%s)", r.Verdict, r.Name, r.Fault)
	} else {
		fmt.Fprintf(&b, "%s (%s)", r.Verdict, r.Name)
	}
	if r.Reason != "" {
		fmt.Fprintf(&b, " — %s", r.Reason)
	}
	b.WriteByte('\n')
	for _, d := range r.CountDiffs {
		fmt.Fprintf(&b, "  %-32s %-8s %d expected, %d seen\n", d.Table, d.Op, d.Expected, d.Seen)
	}
	if r.Verdict != VerdictPass && len(r.CountDiffs) == 0 && (len(r.Added) > 0 || len(r.Removed) > 0) {
		fmt.Fprintf(&b, "  +%d added, -%d removed normalized row write(s)\n", len(r.Added), len(r.Removed))
	}
	fmt.Fprintf(&b, "Note: %s\n", r.Caveat)
	return b.String()
}

// FormatMarkdown renders a PR-ready Markdown write-diff comment.
func (r *CheckResult) FormatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "### write diff: `%s` **%s**\n\n", r.Name, r.Verdict)
	if r.Reason != "" {
		fmt.Fprintf(&b, "%s\n\n", r.Reason)
	}
	if len(r.CountDiffs) > 0 {
		b.WriteString("| Table | Op | Expected | Seen |\n| :--- | :--- | ---: | ---: |\n")
		for _, d := range r.CountDiffs {
			fmt.Fprintf(&b, "| `%s` | `%s` | %d | %d |\n", d.Table, d.Op, d.Expected, d.Seen)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "> **Scope note:** %s\n", r.Caveat)
	return b.String()
}
