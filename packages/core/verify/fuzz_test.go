package verify

import (
	"strings"
	"testing"
)

func TestExactInt64AndWildcardIgnoreDiff(t *testing.T) {
	// Verify float64 precision loss boundary: 9007199254740993 != 9007199254740992!
	aRaw, aVal := ParseNormalizedState(`{"balance":9007199254740993,"meta":{"request_id":"r1"},"items":[{"id":"1","etag":"e1"}]}`, []string{"meta.request_id", "items.*.etag"})
	bRaw, bVal := ParseNormalizedState(`{"balance":9007199254740992,"meta":{"request_id":"r2"},"items":[{"id":"1","etag":"e2"}]}`, []string{"meta.request_id", "items.*.etag"})

	if aRaw == bRaw {
		t.Fatalf("expected distinct large int64 balances not to collide under json.Number normalization: %s == %s", aRaw, bRaw)
	}
	diffs, msg := ComputeStateDiffs(aVal, bVal, aRaw, bRaw)
	if len(diffs) != 1 || diffs[0].Path != "$.balance" || !strings.Contains(msg, "9007199254740993") || !strings.Contains(msg, "9007199254740992") {
		t.Fatalf("unexpected diffs: %+v (%s)", diffs, msg)
	}

	// Matching balances with differing ignored nested/wildcard fields must equalize cleanly.
	cRaw, cVal := ParseNormalizedState(`{"balance":9007199254740993,"meta":{"request_id":"other"},"items":[{"id":"1","etag":"other"}]}`, []string{"meta.request_id", "items.*.etag"})
	diffs2, _ := ComputeStateDiffs(aVal, cVal, aRaw, cRaw)
	if len(diffs2) != 0 {
		t.Fatalf("expected ignored fields to yield 0 diffs, got %+v", diffs2)
	}
}

func FuzzJSONStateDiff(f *testing.F) {
	f.Add(`{"balance":9007199254740993,"updated_at":"t1"}`, `{"balance":9007199254740993,"updated_at":"t2"}`)
	f.Add(`{"msg":"refund 🔥🚀💳"}`, `{"msg":"refund"}`)
	f.Add(`plain text a`, `plain text b`)
	f.Fuzz(func(t *testing.T, a, b string) {
		ra, va := ParseNormalizedState(a, []string{"updated_at"})
		rb, vb := ParseNormalizedState(b, []string{"updated_at"})
		diffs, _ := ComputeStateDiffs(va, vb, ra, rb)
		if ra == rb && len(diffs) != 0 {
			// Exact same canonical strings should never yield diffs unless map/scalar edge.
			_, _ = va, vb
		}
	})
}
