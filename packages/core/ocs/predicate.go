package ocs

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
)

// ResolvePredicatePath extracts a value at dot/index JSON path (e.g., "$.order.status"
// or "$.items[0].amount") from root. Returns (nil, false) if missing or invalid.
func ResolvePredicatePath(root any, rawPath string) (any, bool) {
	if root == nil {
		return nil, false
	}
	p := strings.TrimSpace(rawPath)
	p = strings.TrimPrefix(p, "$")
	p = strings.TrimPrefix(p, ".")
	if p == "" {
		return root, true
	}

	curr := root
	segments := strings.Split(p, ".")
	for _, seg := range segments {
		if seg == "" {
			return nil, false
		}
		// Handle key[idx] or [idx] syntax cleanly.
		for seg != "" {
			if strings.HasPrefix(seg, "[") {
				end := strings.IndexByte(seg, ']')
				if end <= 1 {
					return nil, false
				}
				idx, err := strconv.Atoi(seg[1:end])
				if err != nil || idx < 0 {
					return nil, false
				}
				arr, ok := curr.([]any)
				if !ok || idx >= len(arr) {
					return nil, false
				}
				curr = arr[idx]
				seg = seg[end+1:]
				continue
			}

			key := seg
			rest := ""
			if br := strings.IndexByte(seg, '['); br >= 0 {
				key = seg[:br]
				rest = seg[br:]
			}
			m, ok := curr.(map[string]any)
			if !ok {
				return nil, false
			}
			next, exists := m[key]
			if !exists {
				return nil, false
			}
			curr = next
			seg = rest
		}
	}
	return curr, true
}

// HasPredicateConstraint reports whether p declares at least one check condition.
func HasPredicateConstraint(p StateGuardPredicate) bool {
	return p.Equals != nil ||
		p.NotEquals != nil ||
		len(p.AllowedValues) > 0 ||
		len(p.ForbiddenValues) > 0 ||
		p.GT != nil ||
		p.GTE != nil ||
		p.LT != nil ||
		p.LTE != nil
}

// EvaluatePredicates evaluates all declarative StateGuardPredicates against data.
// Fails closed (returns passed=false and detail/err) if any path is missing,
// predicate has no condition, or value cannot be compared.
func EvaluatePredicates(data any, guards []StateGuardPredicate) (passed bool, detail string, err error) {
	if len(guards) == 0 {
		return true, "", nil
	}
	if data == nil {
		return false, "target state is empty/unreadable", errors.New("ocs: target state is nil")
	}
	for i, g := range guards {
		if strings.TrimSpace(g.Path) == "" {
			return false, fmt.Sprintf("guard[%d] has empty path", i), errors.New("ocs: empty predicate path")
		}
		if !HasPredicateConstraint(g) {
			return false, fmt.Sprintf("guard %q has no predicate condition", g.Path), errors.New("ocs: predicate missing constraint")
		}
		val, found := ResolvePredicatePath(data, g.Path)
		if !found || val == nil {
			return false, fmt.Sprintf("field %q is missing or null (fail-closed)", g.Path), nil
		}

		if g.Equals != nil && !ValuesEqual(val, g.Equals) {
			return false, fmt.Sprintf("field %q = %s (expected equals %s)", g.Path, formatVal(val), formatVal(g.Equals)), nil
		}
		if g.NotEquals != nil && ValuesEqual(val, g.NotEquals) {
			return false, fmt.Sprintf("field %q = %s (forbidden not_equals match)", g.Path, formatVal(val)), nil
		}
		if len(g.AllowedValues) > 0 {
			matched := false
			for _, allowed := range g.AllowedValues {
				if ValuesEqual(val, allowed) {
					matched = true
					break
				}
			}
			if !matched {
				return false, fmt.Sprintf("field %q = %s not in allowed_values", g.Path, formatVal(val)), nil
			}
		}
		if len(g.ForbiddenValues) > 0 {
			for _, forb := range g.ForbiddenValues {
				if ValuesEqual(val, forb) {
					return false, fmt.Sprintf("field %q = %s matches forbidden_values", g.Path, formatVal(forb)), nil
				}
			}
		}

		if err := checkNumericBound(val, g.GT, ">", func(cmp int) bool { return cmp > 0 }); err != nil {
			return false, fmt.Sprintf("field %q: %v", g.Path, err), nil
		}
		if err := checkNumericBound(val, g.GTE, ">=", func(cmp int) bool { return cmp >= 0 }); err != nil {
			return false, fmt.Sprintf("field %q: %v", g.Path, err), nil
		}
		if err := checkNumericBound(val, g.LT, "<", func(cmp int) bool { return cmp < 0 }); err != nil {
			return false, fmt.Sprintf("field %q: %v", g.Path, err), nil
		}
		if err := checkNumericBound(val, g.LTE, "<=", func(cmp int) bool { return cmp <= 0 }); err != nil {
			return false, fmt.Sprintf("field %q: %v", g.Path, err), nil
		}
	}
	return true, "", nil
}

func checkNumericBound(actual any, bound any, op string, okFn func(int) bool) error {
	if bound == nil {
		return nil
	}
	ar, okA := ToExactRat(actual)
	if !okA {
		return fmt.Errorf("value %s is non-numeric for %s comparison", formatVal(actual), op)
	}
	br, okB := ToExactRat(bound)
	if !okB {
		return fmt.Errorf("bound %s is invalid numeric threshold", formatVal(bound))
	}
	if !okFn(ar.Cmp(br)) {
		return fmt.Errorf("value %s failed %s %s", formatVal(actual), op, formatVal(bound))
	}
	return nil
}

// ToExactRat parses JSON/YAML numeric scalars via exact rational math (preserving >2^53 ints).
func ToExactRat(v any) (*big.Rat, bool) {
	if v == nil {
		return nil, false
	}
	switch x := v.(type) {
	case json.Number:
		r := new(big.Rat)
		if _, ok := r.SetString(strings.TrimSpace(x.String())); ok {
			return r, true
		}
		return nil, false
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return nil, false
		}
		r := new(big.Rat)
		if _, ok := r.SetString(s); ok {
			return r, true
		}
		return nil, false
	case int:
		return new(big.Rat).SetInt64(int64(x)), true
	case int64:
		return new(big.Rat).SetInt64(x), true
	case uint64:
		return new(big.Rat).SetUint64(x), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, false
		}
		r := new(big.Rat)
		if _, ok := r.SetString(strconv.FormatFloat(x, 'g', -1, 64)); ok {
			return r, true
		}
		return nil, false
	default:
		return nil, false
	}
}

// ValuesEqual compares scalars with exact numeric equality (never losing int64 precision)
// without conflating types like "0" vs 0 or false vs 0.
func ValuesEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if ar, aNum := numericOnlyRat(a); aNum {
		if br, bNum := numericOnlyRat(b); bNum {
			return ar.Cmp(br) == 0
		}
		return false
	}
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	default:
		ab, errA := json.Marshal(a)
		bb, errB := json.Marshal(b)
		return errA == nil && errB == nil && string(ab) == string(bb)
	}
}

func numericOnlyRat(v any) (*big.Rat, bool) {
	switch v.(type) {
	case json.Number, int, int64, uint64, float64:
		return ToExactRat(v)
	default:
		return nil, false
	}
}

func formatVal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}
