package runner

import "testing"

func TestAddedIDCondition(t *testing.T) {
	item := func(id string) any { return map[string]any{"id": id} }
	for _, tc := range []struct {
		name          string
		before, after any
		want, invalid bool
	}{
		{"only addition", []any{}, []any{item("a")}, true, false},
		{"reordered", []any{item("b"), item("c")}, []any{item("c"), item("a"), item("b")}, true, false},
		{"replaced an existing ID", []any{item("b")}, []any{item("c"), item("a")}, false, false},
		{"already present", []any{item("a")}, []any{item("a"), item("b")}, false, false},
		{"missing snapshot", nil, []any{item("a")}, false, true},
		{"malformed entry", []any{}, []any{42}, false, true},
		{"duplicate", []any{}, []any{item("a"), item("a")}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := EvalConditionExpression("current.tags added_id forward.tag_id", map[string]any{"tags": tc.after}, map[string]any{"tags": tc.before}, map[string]any{"tag_id": "a"})
			if got != tc.want || (err != nil) != tc.invalid {
				t.Fatalf("got %t, %v", got, err)
			}
		})
	}
}
