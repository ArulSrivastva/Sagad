package ocs

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestEvaluatePredicatesExactNumericAndFailClosed(t *testing.T) {
	dec := json.NewDecoder(bytes.NewReader([]byte(`{"order":{"status":"confirmed","amount":9007199254740993}}`)))
	dec.UseNumber()
	var data any
	if err := dec.Decode(&data); err != nil {
		t.Fatalf("decode: %v", err)
	}

	ok, detail, err := EvaluatePredicates(data, []StateGuardPredicate{
		{Path: "$.order.status", AllowedValues: []any{"pending", "confirmed"}, ForbiddenValues: []any{"dispatched"}},
		{Path: "$.order.amount", Equals: json.Number("9007199254740993"), GTE: "9007199254740993", LT: "9007199254740994"},
	})
	if err != nil || !ok {
		t.Fatalf("expected predicates to pass, ok=%v detail=%q err=%v", ok, detail, err)
	}

	// Verify 9007199254740992 != 9007199254740993 (zero float64 rounding).
	ok2, detail2, _ := EvaluatePredicates(data, []StateGuardPredicate{
		{Path: "$.order.amount", Equals: json.Number("9007199254740992")},
	})
	if ok2 {
		t.Fatalf("expected 9007199254740993 != 9007199254740992, got match (%s)", detail2)
	}

	// Missing path must fail closed!
	okMissing, detailMissing, _ := EvaluatePredicates(data, []StateGuardPredicate{
		{Path: "$.order.nonexistent", AllowedValues: []any{"ok"}},
	})
	if okMissing || detailMissing == "" {
		t.Fatalf("expected missing path to fail closed")
	}
}

func FuzzUndoableUntilPredicate(f *testing.F) {
	f.Add(`{"order":{"status":"dispatched","amount":9007199254740993}}`, "$.order.status", "confirmed")
	f.Add(`{"items":[{"id":1}]}`, "$.items[0].id", "1")
	f.Add(`not json`, "$..bad", "x")
	f.Fuzz(func(t *testing.T, rawJSON, path, eq string) {
		dec := json.NewDecoder(bytes.NewReader([]byte(rawJSON)))
		dec.UseNumber()
		var data any
		_ = dec.Decode(&data)
		_, _, _ = EvaluatePredicates(data, []StateGuardPredicate{
			{Path: path, Equals: eq},
		})
	})
}
