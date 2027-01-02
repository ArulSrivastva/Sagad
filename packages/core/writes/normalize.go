package writes

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

var defaultIgnoredCols = map[string]bool{
	"created_at": true,
	"updated_at": true,
	"deleted_at": true,
	"modified_at": true,
	"timestamp":  true,
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// NormalizeOptions controls column ignoring, masking, and generated-ID relabeling.
type NormalizeOptions struct {
	IgnoreCols []string
	MaskCols   []string
}

// Normalize transforms raw trigger journal rows into deterministic, redacted
// NormalizedWrite entries:
//   - Replaces generated IDs on INSERT (UUIDs or numeric PKs) with stable labels
//     in order of first appearance (e.g., "orders#new1"), keeping cross-table
//     references consistent.
//   - Drops default timestamp columns plus any user-supplied IgnoreCols.
//   - Masks MaskCols with "[MASKED]" and scrubs strings via packages/core/redact.
//   - Preserves ordinary business values (amounts, statuses) so regressions fail.
func Normalize(rows []JournalRow, opts NormalizeOptions) []NormalizedWrite {
	ignore := make(map[string]bool, len(defaultIgnoredCols)+len(opts.IgnoreCols))
	for k, v := range defaultIgnoredCols {
		ignore[k] = v
	}
	for _, c := range opts.IgnoreCols {
		if t := strings.ToLower(strings.TrimSpace(c)); t != "" {
			ignore[t] = true
		}
	}
	mask := make(map[string]bool, len(opts.MaskCols))
	for _, c := range opts.MaskCols {
		if t := strings.ToLower(strings.TrimSpace(c)); t != "" {
			mask[t] = true
		}
	}

	// Pass 1: assign stable labels to generated IDs introduced by INSERTs.
	idMap := make(map[string]string) // raw id string -> label
	tableSeq := make(map[string]int)
	for _, r := range rows {
		if r.Op != "INSERT" || len(r.PK) == 0 {
			continue
		}
		shortTable := shortTableName(r.Table)
		pkKeys := sortedKeys(r.PK)
		for _, k := range pkKeys {
			rawVal := stringifyID(r.PK[k])
			if rawVal == "" || !looksGeneratedID(rawVal) {
				continue
			}
			if _, exists := idMap[rawVal]; !exists {
				tableSeq[shortTable]++
				idMap[rawVal] = fmt.Sprintf("%s#new%d", shortTable, tableSeq[shortTable])
			}
		}
	}

	// Pass 2: build normalized writes applying idMap (ONLY to UUIDs and ID/FK columns
	// so numeric amounts like amount_cents=100 are never corrupted by order_id=100),
	// ignore, mask, redact, and compact UPDATE diffs (changed columns only).
	out := make([]NormalizedWrite, 0, len(rows))
	for _, r := range rows {
		pk := normalizeMap(r.PK, idMap, ignore, mask, true)
		oldRow := normalizeMap(r.OldRow, idMap, ignore, mask, false)
		newRow := normalizeMap(r.NewRow, idMap, ignore, mask, false)
		if r.Op == "UPDATE" {
			oldRow, newRow = compactUpdateDiff(oldRow, newRow)
		}
		out = append(out, NormalizedWrite{
			Table:  r.Table,
			Op:     r.Op,
			PK:     pk,
			OldRow: oldRow,
			NewRow: newRow,
		})
	}
	return out
}

func compactUpdateDiff(oldRow, newRow map[string]any) (map[string]any, map[string]any) {
	if len(oldRow) == 0 || len(newRow) == 0 {
		return oldRow, newRow
	}
	cOld := make(map[string]any)
	cNew := make(map[string]any)
	keys := make(map[string]bool, len(oldRow)+len(newRow))
	for k := range oldRow {
		keys[k] = true
	}
	for k := range newRow {
		keys[k] = true
	}
	for k := range keys {
		ov, oOk := oldRow[k]
		nv, nOk := newRow[k]
		ob, _ := json.Marshal(ov)
		nb, _ := json.Marshal(nv)
		if oOk != nOk || string(ob) != string(nb) {
			if oOk {
				cOld[k] = ov
			}
			if nOk {
				cNew[k] = nv
			}
		}
	}
	if len(cOld) == 0 {
		cOld = nil
	}
	if len(cNew) == 0 {
		cNew = nil
	}
	return cOld, cNew
}

func isIDColumn(col string, isPK bool) bool {
	if isPK {
		return true
	}
	lc := strings.ToLower(col)
	return lc == "id" || strings.HasSuffix(lc, "_id") || strings.HasSuffix(lc, "_ids")
}

func normalizeMap(src map[string]any, idMap map[string]string, ignore, mask map[string]bool, isPK bool) map[string]any {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		lk := strings.ToLower(k)
		if ignore[lk] {
			continue
		}
		if mask[lk] {
			dst[k] = "[MASKED]"
			continue
		}
		dst[k] = normalizeValue(v, idMap, isIDColumn(k, isPK))
	}
	if len(dst) == 0 {
		return nil
	}
	return dst
}

func normalizeValue(v any, idMap map[string]string, allowNumericIDSub bool) any {
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case string:
		if uuidRe.MatchString(x) || allowNumericIDSub {
			if lbl, ok := idMap[x]; ok {
				return lbl
			}
		}
		return redact.Scrub(x)
	case json.Number:
		if allowNumericIDSub {
			if lbl, ok := idMap[x.String()]; ok {
				return lbl
			}
		}
		return x
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, val := range x {
			m[k] = normalizeValue(val, idMap, isIDColumn(k, false))
		}
		return m
	case []any:
		arr := make([]any, len(x))
		for i, val := range x {
			arr[i] = normalizeValue(val, idMap, allowNumericIDSub)
		}
		return arr
	default:
		if allowNumericIDSub {
			if s := stringifyID(v); s != "" {
				if lbl, ok := idMap[s]; ok {
					return lbl
				}
			}
		}
		return v
	}
}

func looksGeneratedID(s string) bool {
	if uuidRe.MatchString(s) {
		return true
	}
	// Purely numeric IDs (BIGSERIAL / IDENTITY / sequence values).
	if len(s) > 0 {
		allDigits := true
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
	}
	return false
}

func stringifyID(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case int, int32, int64, uint, uint32, uint64:
		return fmt.Sprintf("%d", x)
	default:
		return ""
	}
}

func shortTableName(fq string) string {
	if idx := strings.LastIndex(fq, "."); idx >= 0 && idx+1 < len(fq) {
		return fq[idx+1:]
	}
	return fq
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
