package verify

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func splitIgnoreSpec(spec string) []string {
	if strings.TrimSpace(spec) == "" {
		return nil
	}
	parts := strings.Split(spec, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func assertValidDiffOrdering(t *testing.T, diffs []struct{ path string }) {
	t.Helper()
	if !sort.SliceIsSorted(diffs, func(i, j int) bool { return diffs[i].path < diffs[j].path }) {
		t.Fatalf("diffs not sorted by path: %+v", diffs)
	}
}

func FuzzParseNormalizedState(f *testing.F) {
	seeds := []struct {
		raw     string
		ignores string
	}{
		{``, ``},
		{`   `, `updated_at`},
		{`null`, `updated_at`},
		{`true`, ``},
		{`9007199254740993`, ``},
		{`{"balance":9007199254740993,"updated_at":"t1"}`, `updated_at`},
		{`{"balance":9223372036854775807,"meta":{"request_id":"r1","keep":1}}`, `meta.request_id`},
		{`{"balance":-9223372036854775808,"meta":{"trace_id":"t1"}}`, `$.meta.trace_id`},
		{`{"items":[{"id":1,"etag":"a"},{"id":2,"etag":"b"}]}`, `items.*.etag`},
		{`{"a":[{"b":[{"c":"drop","keep":"yes"}]}]}`, `a.*.b.*.c`},
		{`{"k":"v"} {"trailing":true}`, `k`},
		{`{"unclosed":[1,2,3`, `unclosed`},
		{`plain text output`, `foo,bar.baz,items.*.id`},
		{`{"unicode":"नमस्ते 🔥🚀","nested":{"":null}}`, `nested.`},
		{`[{"x":1,"ts":10},{"x":2,"ts":20}]`, `*.ts`},
		{`{"dup":1,"dup":2}`, ``},
		{`{"big_dec":12345678901234567890.000001}`, ``},
	}
	for _, s := range seeds {
		f.Add(s.raw, s.ignores)
	}

	f.Fuzz(func(t *testing.T, raw, ignoreSpec string) {
		ignores := splitIgnoreSpec(ignoreSpec)

		// 1. Determinism & panic-freedom across repeated calls.
		canon1, val1 := ParseNormalizedState(raw, ignores)
		canon2, val2 := ParseNormalizedState(raw, ignores)
		if canon1 != canon2 {
			t.Fatalf("ParseNormalizedState non-deterministic canonical string: %q != %q", canon1, canon2)
		}
		if !reflect.DeepEqual(val1, val2) {
			t.Fatalf("ParseNormalizedState non-deterministic parsed value: %#v != %#v", val1, val2)
		}

		// 2. Idempotence: re-parsing canonical output with the same ignores must yield identical output.
		canon3, val3 := ParseNormalizedState(canon1, ignores)
		if canon1 != canon3 {
			t.Fatalf("ParseNormalizedState not idempotent: %q -> %q", canon1, canon3)
		}
		if !reflect.DeepEqual(val1, val3) {
			t.Fatalf("ParseNormalizedState parsed value not idempotent: %#v -> %#v", val1, val3)
		}

		// 3. Reflexivity with ComputeStateDiffs: identical normalized state must yield 0 diffs.
		diffs, msg := ComputeStateDiffs(val1, val2, canon1, canon2)
		if len(diffs) != 0 || msg != "" {
			t.Fatalf("identical normalized state produced diffs: %+v (%q)", diffs, msg)
		}

		// 4. Valid single-JSON inputs must never decode numbers as float64.
		assertNoFloat64(t, val1)
	})
}

func assertNoFloat64(t *testing.T, v any) {
	t.Helper()
	switch x := v.(type) {
	case float64, float32:
		t.Fatalf("unexpected float value %T(%v); expected json.Number", x, x)
	case map[string]any:
		for _, child := range x {
			assertNoFloat64(t, child)
		}
	case []any:
		for _, child := range x {
			assertNoFloat64(t, child)
		}
	}
}

func FuzzComputeStateDiffs(f *testing.F) {
	seeds := []struct {
		want    string
		got     string
		ignores string
	}{
		{`{"balance":9007199254740993}`, `{"balance":9007199254740992}`, ``},
		{`{"balance":9223372036854775807}`, `{"balance":9223372036854775806}`, ``},
		{`{"balance":-9223372036854775808}`, `{"balance":-9223372036854775807}`, ``},
		{`{"a":1,"b":2}`, `{"b":2,"a":1}`, ``},
		{`{"a":1,"ts":"t1"}`, `{"a":1,"ts":"t2"}`, `ts`},
		{`{"meta":{"request_id":"r1","v":1}}`, `{"meta":{"request_id":"r2","v":1}}`, `meta.request_id`},
		{`{"items":[{"id":1,"etag":"a"},{"id":2,"etag":"b"}]}`, `{"items":[{"id":1,"etag":"x"},{"id":2,"etag":"y"}]}`, `items.*.etag`},
		{`{"items":[1,2]}`, `{"items":[1,2,3]}`, ``},
		{`{"items":[1,2,3]}`, `{"items":[1]}`, ``},
		{`{"a":{"nested":true}}`, `{"a":null}`, ``},
		{`{"a":null}`, `{}`, ``},
		{`{"num":1}`, `{"num":"1"}`, ``},
		{`plain A`, `plain B`, ``},
		{``, `{}`, ``},
		{`{"emoji":"🔥"}`, `{"emoji":"🚀"}`, ``},
	}
	for _, s := range seeds {
		f.Add(s.want, s.got, s.ignores)
	}

	f.Fuzz(func(t *testing.T, wantInput, gotInput, ignoreSpec string) {
		ignores := splitIgnoreSpec(ignoreSpec)
		wantRaw, wantVal := ParseNormalizedState(wantInput, ignores)
		gotRaw, gotVal := ParseNormalizedState(gotInput, ignores)

		// 1. Determinism across repeated runs.
		diffs1, msg1 := ComputeStateDiffs(wantVal, gotVal, wantRaw, gotRaw)
		diffs2, msg2 := ComputeStateDiffs(wantVal, gotVal, wantRaw, gotRaw)
		if !reflect.DeepEqual(diffs1, diffs2) || msg1 != msg2 {
			t.Fatalf("ComputeStateDiffs non-deterministic: (%+v, %q) vs (%+v, %q)", diffs1, msg1, diffs2, msg2)
		}

		// 2. Output diffs must be sorted by Path and summary message must be consistent.
		paths := make([]struct{ path string }, len(diffs1))
		for i, d := range diffs1 {
			paths[i].path = d.Path
		}
		assertValidDiffOrdering(t, paths)
		if len(diffs1) == 0 && msg1 != "" {
			t.Fatalf("expected empty summary when diffs is empty, got %q", msg1)
		}
		if len(diffs1) > 0 && msg1 == "" {
			t.Fatalf("expected non-empty summary when diffs is non-empty: %+v", diffs1)
		}

		// 3. Symmetry: swapping want and got yields the exact same sorted paths and swapped Want/Got.
		revDiffs, _ := ComputeStateDiffs(gotVal, wantVal, gotRaw, wantRaw)
		if len(diffs1) != len(revDiffs) {
			t.Fatalf("asymmetric diff count: forward=%d reverse=%d", len(diffs1), len(revDiffs))
		}
		for i := range diffs1 {
			if diffs1[i].Path != revDiffs[i].Path {
				t.Fatalf("asymmetric diff path at %d: %q != %q", i, diffs1[i].Path, revDiffs[i].Path)
			}
			if diffs1[i].Want != revDiffs[i].Got || diffs1[i].Got != revDiffs[i].Want {
				t.Fatalf("asymmetric want/got at %s: forward=(%q,%q) reverse=(%q,%q)",
					diffs1[i].Path, diffs1[i].Want, diffs1[i].Got, revDiffs[i].Want, revDiffs[i].Got)
			}
		}

		// 4. Canonical equality implies zero diffs.
		if wantRaw == gotRaw && len(diffs1) != 0 {
			t.Fatalf("equal canonical JSON %q produced diffs: %+v", wantRaw, diffs1)
		}
	})
}

func TestParseAndDiffProperties(t *testing.T) {
	t.Run("int64 boundary precision beyond float64 mantissa", func(t *testing.T) {
		cases := [][2]string{
			{`{"id":9007199254740992}`, `{"id":9007199254740993}`},
			{`{"id":9223372036854775807}`, `{"id":9223372036854775806}`},
			{`{"id":-9223372036854775808}`, `{"id":-9223372036854775807}`},
		}
		for _, tc := range cases {
			wRaw, wVal := ParseNormalizedState(tc[0], nil)
			gRaw, gVal := ParseNormalizedState(tc[1], nil)
			wm := wVal.(map[string]any)
			if _, ok := wm["id"].(json.Number); !ok {
				t.Fatalf("expected json.Number, got %T", wm["id"])
			}
			diffs, _ := ComputeStateDiffs(wVal, gVal, wRaw, gRaw)
			if len(diffs) != 1 || diffs[0].Path != "$.id" {
				t.Fatalf("expected single $.id diff for %v vs %v, got %+v", tc[0], tc[1], diffs)
			}
		}
	})

	t.Run("ignored fields with top-level, nested, $. prefix, and wildcard paths", func(t *testing.T) {
		ignores := []string{"updated_at", "meta.request_id", "$.meta.trace_id", "items.*.etag"}
		a := `{"updated_at":"t1","meta":{"request_id":"r1","trace_id":"x1","keep":1},"items":[{"id":1,"etag":"e1"},{"id":2,"etag":"e2"}]}`
		b := `{"updated_at":"t2","meta":{"request_id":"r2","trace_id":"x2","keep":1},"items":[{"id":1,"etag":"e9"},{"id":2,"etag":"e8"}]}`
		aRaw, aVal := ParseNormalizedState(a, ignores)
		bRaw, bVal := ParseNormalizedState(b, ignores)
		diffs, msg := ComputeStateDiffs(aVal, bVal, aRaw, bRaw)
		if len(diffs) != 0 || msg != "" {
			t.Fatalf("expected 0 diffs when only ignored fields differ, got %+v (%q)", diffs, msg)
		}

		// Mutating a non-ignored sibling must still be reported.
		c := `{"updated_at":"t3","meta":{"request_id":"r3","trace_id":"x3","keep":2},"items":[{"id":1,"etag":"e0"},{"id":2,"etag":"e0"}]}`
		cRaw, cVal := ParseNormalizedState(c, ignores)
		diffs2, _ := ComputeStateDiffs(aVal, cVal, aRaw, cRaw)
		if len(diffs2) != 1 || diffs2[0].Path != "$.meta.keep" {
			t.Fatalf("expected single $.meta.keep diff, got %+v", diffs2)
		}
	})

	t.Run("invalid JSON and trailing tokens fall back safely without panicking", func(t *testing.T) {
		raw1, val1 := ParseNormalizedState(`{"a":1} trailing`, []string{"a"})
		if raw1 != `{"a":1} trailing` || val1 != `{"a":1} trailing` {
			t.Fatalf("expected raw fallback for trailing tokens, got (%q, %#v)", raw1, val1)
		}
		raw2, val2 := ParseNormalizedState(`{"a":1`, []string{"a"})
		if raw2 != `{"a":1` || val2 != `{"a":1` {
			t.Fatalf("expected raw fallback for malformed JSON, got (%q, %#v)", raw2, val2)
		}
	})
}
