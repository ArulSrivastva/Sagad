package writes

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewBlocksInCIModeAndScrubsSecrets(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "refund.baseline.json")
	orig := BuildBaseline("refund", "h1", []NormalizedWrite{
		{Table: "public.refunds", Op: "INSERT", PK: map[string]any{"id": "refunds#new1"}, NewRow: map[string]any{"amount": json.Number("1000")}},
	}, NormalizeOptions{})
	if err := SaveBaseline(basePath, orig); err != nil {
		t.Fatal(err)
	}

	// Candidate with an unredacted secret MUST be scrubbed before hitting .new.json.
	cand := BuildBaseline("refund", "h1", []NormalizedWrite{
		{
			Table:  "public.refunds",
			Op:     "INSERT",
			PK:     map[string]any{"id": "refunds#new1"},
			NewRow: map[string]any{"amount": json.Number("2000"), "note": "Bearer " + "tok_" + "SECRET_IN_PENDING_999"},
		},
	}, NormalizeOptions{})
	pendingPath, err := SavePendingBaseline(basePath, cand)
	if err != nil {
		t.Fatalf("SavePendingBaseline: %v", err)
	}
	if !strings.HasSuffix(pendingPath, "refund.baseline.new.json") {
		t.Fatalf("unexpected pending path: %s", pendingPath)
	}
	//nolint:gosec // reads test pending file in temp dir
	pendingRaw, err := os.ReadFile(pendingPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(pendingRaw), "SECRET_IN_PENDING_999") {
		t.Fatalf("unredacted secret leaked into pending baseline:\n%s", string(pendingRaw))
	}

	// CI=true MUST fail closed without modifying committed or pending baselines.
	t.Setenv("CI", "true")
	var out bytes.Buffer
	_, revErr := ReviewInteractive(dir, strings.NewReader("a\n"), &out, false)
	if !errors.Is(revErr, ErrReviewBlockedInCI) {
		t.Fatalf("expected ErrReviewBlockedInCI when CI=true, got %v", revErr)
	}
	loadedOrig, err := LoadBaseline(basePath)
	if err != nil || loadedOrig.Writes[0].NewRow["amount"] != json.Number("1000") {
		t.Fatalf("committed baseline mutated during blocked CI review: %+v err=%v", loadedOrig, err)
	}
}

func TestReviewAcceptRejectSkipAndUnreferenced(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CI", "")

	b1 := filepath.Join(dir, "accept_me.baseline.json")
	b2 := filepath.Join(dir, "reject_me.baseline.json")
	b3 := filepath.Join(dir, "skip_me.baseline.json")
	b4 := filepath.Join(dir, "stale_unused.baseline.json")

	orig := BuildBaseline("s", "h", []NormalizedWrite{{Table: "t", Op: "INSERT", NewRow: map[string]any{"v": json.Number("1")}}}, NormalizeOptions{})
	cand := BuildBaseline("s", "h", []NormalizedWrite{{Table: "t", Op: "INSERT", NewRow: map[string]any{"v": json.Number("2")}}}, NormalizeOptions{})

	for _, p := range []string{b1, b2, b3, b4} {
		if err := SaveBaseline(p, orig); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{b1, b2, b3} {
		if _, err := SavePendingBaseline(p, cand); err != nil {
			t.Fatal(err)
		}
	}

	// Sorted order: accept_me, reject_me, skip_me.
	var out bytes.Buffer
	sum, err := ReviewInteractive(dir, strings.NewReader("a\nr\ns\n"), &out, false)
	if err != nil {
		t.Fatalf("ReviewInteractive: %v", err)
	}
	if len(sum.Accepted) != 1 || len(sum.Rejected) != 1 || len(sum.Skipped) != 1 {
		t.Fatalf("unexpected review summary: %+v", sum)
	}

	// accept_me promoted and .new.json removed.
	got1, _ := LoadBaseline(b1)
	if got1.Writes[0].NewRow["v"] != json.Number("2") {
		t.Fatalf("expected accepted baseline v=2, got %+v", got1)
	}
	if _, err := os.Stat(PendingPathFor(b1)); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be deleted after accept", PendingPathFor(b1))
	}

	// reject_me kept original v=1 and .new.json removed.
	got2, _ := LoadBaseline(b2)
	if got2.Writes[0].NewRow["v"] != json.Number("1") {
		t.Fatalf("expected rejected baseline to stay v=1, got %+v", got2)
	}
	if _, err := os.Stat(PendingPathFor(b2)); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be deleted after reject", PendingPathFor(b2))
	}

	// skip_me left both committed and .new.json intact.
	if _, err := os.Stat(PendingPathFor(b3)); err != nil {
		t.Fatalf("expected %s to remain after skip: %v", PendingPathFor(b3), err)
	}

	// --unreferenced detects stale_unused.baseline.json when tests reference the others.
	testDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(testDir, "suite_test.go"), []byte(`"accept_me" "reject_me" "skip_me"`), 0o600); err != nil {
		t.Fatal(err)
	}
	unref, err := FindUnreferencedBaselines(dir, []string{testDir})
	if err != nil {
		t.Fatalf("FindUnreferencedBaselines: %v", err)
	}
	if len(unref) != 1 || filepath.Base(unref[0]) != "stale_unused.baseline.json" {
		t.Fatalf("expected [stale_unused.baseline.json], got %v", unref)
	}
}
