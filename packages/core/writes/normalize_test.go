package writes

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeStableIDsAnd20IdenticalRuns(t *testing.T) {
	makeRun := func(orderID, refundID, ts string) []JournalRow {
		return []JournalRow{
			{
				Seq:   1,
				Table: "public.orders",
				Op:    "INSERT",
				PK:    map[string]any{"id": orderID},
				NewRow: map[string]any{
					"id":         orderID,
					"status":     "refunded",
					"created_at": ts,
					"updated_at": ts,
				},
			},
			{
				Seq:   2,
				Table: "public.refunds",
				Op:    "INSERT",
				PK:    map[string]any{"id": refundID},
				NewRow: map[string]any{
					"id":           refundID,
					"order_id":     orderID,
					"amount_cents": json.Number("1000"),
					"note":         "ok token=" + "sk_" + "test_SECRETVALUE123456",
					"email":        "alice@example.com",
					"created_at":   ts,
				},
			},
		}
	}

	opts := NormalizeOptions{MaskCols: []string{"email"}}
	baseRows := makeRun("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "2027-01-01T00:00:00Z")
	base := BuildBaseline("refund", "hash1", Normalize(baseRows, opts), opts)

	// Verify FK consistency, masking, and redaction.
	if base.Writes[0].PK["id"] != "orders#new1" {
		t.Fatalf("expected orders#new1, got %v", base.Writes[0].PK["id"])
	}
	if base.Writes[1].NewRow["order_id"] != "orders#new1" {
		t.Fatalf("expected cross-table FK orders#new1, got %v", base.Writes[1].NewRow["order_id"])
	}
	if base.Writes[1].NewRow["email"] != "[MASKED]" {
		t.Fatalf("expected masked email, got %v", base.Writes[1].NewRow["email"])
	}
	if strings.Contains(base.Writes[1].NewRow["note"].(string), "SECRETVALUE123456") {
		t.Fatalf("secret leaked in baseline note: %v", base.Writes[1].NewRow["note"])
	}
	if _, hasTS := base.Writes[0].NewRow["created_at"]; hasTS {
		t.Fatal("expected created_at timestamp to be ignored by default")
	}

	// 20 runs with completely different UUIDs and timestamps must give 20 PASS verdicts.
	for i := 0; i < 20; i++ {
		oid := fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%010d01", i)
		rid := fmt.Sprintf("bbbbbbbb-bbbb-4bbb-8bbb-%010d02", i)
		seen := Normalize(makeRun(oid, rid, "2027-02-01T12:34:56Z"), opts)
		res := Compare(base, seen, false, "")
		if res.Verdict != VerdictPass || res.ExitCode() != 0 {
			t.Fatalf("run %d expected PASS, got %+v", i+1, res)
		}
	}

	// Wrong business amount MUST produce CHANGED (never silently pass).
	wrongRows := makeRun("33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444", "2027-03-01T00:00:00Z")
	wrongRows[1].NewRow["amount_cents"] = json.Number("2000")
	wrongRes := Compare(base, Normalize(wrongRows, opts), false, "")
	if wrongRes.Verdict != VerdictChanged || wrongRes.ExitCode() != 2 {
		t.Fatalf("expected CHANGED on wrong amount, got %+v", wrongRes)
	}
}

func TestCompareEmptyCatalogLostResponseAndPersistence(t *testing.T) {
	base := BuildBaseline("refund", "h1", []NormalizedWrite{
		{Table: "public.refunds", Op: "INSERT", PK: map[string]any{"id": "refunds#new1"}, NewRow: map[string]any{"amount": json.Number("1000")}},
		{Table: "public.accounts", Op: "UPDATE", PK: map[string]any{"id": "acct_1"}, OldRow: map[string]any{"balance": json.Number("5000")}, NewRow: map[string]any{"balance": json.Number("4000")}},
	}, NormalizeOptions{})

	// Empty journal -> UNVERIFIED (never PASS).
	emptyRes := Compare(base, nil, false, "")
	if emptyRes.Verdict != VerdictUnverified || emptyRes.ExitCode() != 2 {
		t.Fatalf("expected UNVERIFIED on empty journal, got %+v", emptyRes)
	}

	// Catalog changed mid-run -> UNVERIFIED.
	ddlRes := Compare(base, base.Writes, true, "")
	if ddlRes.Verdict != VerdictUnverified || ddlRes.ExitCode() != 2 {
		t.Fatalf("expected UNVERIFIED on catalog change, got %+v", ddlRes)
	}

	// Lost-response fault producing duplicate writes -> FAIL with count diffs.
	dup := append(append([]NormalizedWrite(nil), base.Writes...), base.Writes...)
	faultRes := Compare(base, dup, false, "lost-response")
	if faultRes.Verdict != VerdictFail || faultRes.ExitCode() != 2 || len(faultRes.CountDiffs) != 2 {
		t.Fatalf("expected FAIL with 2 count diffs, got %+v", faultRes)
	}
	if !strings.Contains(faultRes.FormatText(), "1 expected, 2 seen") {
		t.Fatalf("unexpected text output:\n%s", faultRes.FormatText())
	}
	if !strings.Contains(faultRes.FormatMarkdown(), "write diff: `refund` **FAIL**") {
		t.Fatalf("unexpected markdown output:\n%s", faultRes.FormatMarkdown())
	}

	// Baseline save/load round-trip.
	bp := filepath.Join(t.TempDir(), "baselines", "refund.json")
	if err := SaveBaseline(bp, base); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}
	loaded, err := LoadBaseline(bp)
	if err != nil {
		t.Fatalf("LoadBaseline: %v", err)
	}
	if loaded.Name != base.Name || len(loaded.Writes) != 2 {
		t.Fatalf("round-trip mismatch: %+v", loaded)
	}

	// Install refuses without disposable=true.
	if _, err := Install(context.Background(), nil, InstallOptions{Disposable: false}); err == nil {
		t.Fatal("expected error installing with nil pool / non-disposable")
	}

	// Production-looking DSN guard rejects unsafe names.
	if err := checkSafeDisposableDSN("postgres://user:pass@db.prod.example.com/app"); err == nil {
		t.Fatal("expected production-looking DSN to be rejected")
	}
	if err := checkSafeDisposableDSN("postgres://user:pass@127.0.0.1:5432/sagad_test"); err != nil {
		t.Fatalf("expected disposable local DSN to pass, got %v", err)
	}
}

func TestNormalizeNumericIDDoesNotCorruptAmountAndCompactsUpdates(t *testing.T) {
	rows := []JournalRow{
		{
			Seq:    1,
			Table:  "public.orders",
			Op:     "INSERT",
			PK:     map[string]any{"id": json.Number("100")},
			NewRow: map[string]any{"id": json.Number("100"), "amount_cents": json.Number("100"), "status": "paid"},
		},
		{
			Seq:    2,
			Table:  "public.refunds",
			Op:     "INSERT",
			PK:     map[string]any{"id": json.Number("200")},
			NewRow: map[string]any{"id": json.Number("200"), "order_id": json.Number("100"), "amount_cents": json.Number("100")},
		},
		{
			Seq:    3,
			Table:  "public.orders",
			Op:     "UPDATE",
			PK:     map[string]any{"id": json.Number("100")},
			OldRow: map[string]any{"id": json.Number("100"), "amount_cents": json.Number("100"), "status": "paid", "unchanged_col": "keep"},
			NewRow: map[string]any{"id": json.Number("100"), "amount_cents": json.Number("100"), "status": "refunded", "unchanged_col": "keep"},
		},
	}

	norm := Normalize(rows, NormalizeOptions{})
	if norm[0].PK["id"] != "orders#new1" {
		t.Fatalf("expected PK orders#new1, got %v", norm[0].PK["id"])
	}
	// Critical regression: amount_cents=100 MUST stay 100, NOT become "orders#new1".
	if norm[0].NewRow["amount_cents"] != json.Number("100") {
		t.Fatalf("amount_cents corrupted by ID normalizer: %#v", norm[0].NewRow["amount_cents"])
	}
	if norm[1].NewRow["order_id"] != "orders#new1" {
		t.Fatalf("expected FK order_id -> orders#new1, got %v", norm[1].NewRow["order_id"])
	}
	if norm[1].NewRow["amount_cents"] != json.Number("100") {
		t.Fatalf("refund amount_cents corrupted by ID normalizer: %#v", norm[1].NewRow["amount_cents"])
	}
	// Compact UPDATE diff: unchanged_col MUST be omitted, only status kept.
	if _, hasUnchanged := norm[2].NewRow["unchanged_col"]; hasUnchanged {
		t.Fatalf("expected unchanged_col to be stripped from compact UPDATE diff: %#v", norm[2].NewRow)
	}
	if norm[2].OldRow["status"] != "paid" || norm[2].NewRow["status"] != "refunded" {
		t.Fatalf("expected status paid->refunded in compact UPDATE diff, got old=%#v new=%#v", norm[2].OldRow, norm[2].NewRow)
	}
}

func TestNormalizeNeverMasksPreSeededCustomerSwap(t *testing.T) {
	baseRows := []JournalRow{
		{
			Seq:    1,
			Table:  "public.refunds",
			Op:     "INSERT",
			PK:     map[string]any{"id": json.Number("501")},
			NewRow: map[string]any{"id": json.Number("501"), "customer_id": json.Number("42"), "amount_cents": json.Number("1000")},
		},
	}
	wrongCustomerRows := []JournalRow{
		{
			Seq:    1,
			Table:  "public.refunds",
			Op:     "INSERT",
			PK:     map[string]any{"id": json.Number("502")},
			NewRow: map[string]any{"id": json.Number("502"), "customer_id": json.Number("99"), "amount_cents": json.Number("1000")},
		},
	}
	base := BuildBaseline("refund", "h1", Normalize(baseRows, NormalizeOptions{}), NormalizeOptions{})
	seen := Normalize(wrongCustomerRows, NormalizeOptions{})
	if seen[0].NewRow["customer_id"] != json.Number("99") {
		t.Fatalf("pre-seeded customer_id must not be relabeled, got %#v", seen[0].NewRow["customer_id"])
	}
	res := Compare(base, seen, false, "")
	if res.Verdict != VerdictChanged || res.ExitCode() != 2 {
		t.Fatalf("expected CHANGED when pre-seeded customer_id changes 42->99, got %+v", res)
	}
}
