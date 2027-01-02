package pgsnapshot

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
	"github.com/jackc/pgx/v5/pgxpool"
)

func str(s string) *string { return &s }

// snapshot builds a one-table snapshot keyed by id, without a database.
func snapshot(t *testing.T, s *Snapshotter, records ...map[string]*string) *Snapshot {
	t.Helper()
	snap := s.empty()
	for _, r := range records {
		if err := s.add(snap, "t", []string{"id"}, r); err != nil {
			t.Fatal(err)
		}
	}
	return snap
}

func TestDiff(t *testing.T) {
	s, err := New(nil, "t")
	if err != nil {
		t.Fatal(err)
	}
	base := map[string]*string{"id": str("1"), "v": str("a")}
	for _, tc := range []struct {
		name  string
		after []map[string]*string
		want  []Change
	}{
		{"restored", []map[string]*string{base}, nil},
		{"removed", nil, []Change{{Table: "t", PrimaryKey: "id=1", Kind: Removed}}},
		{"added", []map[string]*string{base, {"id": str("2"), "v": str("a")}}, []Change{{Table: "t", PrimaryKey: "id=2", Kind: Added}}},
		{"changed", []map[string]*string{{"id": str("1"), "v": str("b")}}, []Change{{Table: "t", PrimaryKey: "id=1", Kind: Changed, Columns: []string{"v"}}}},
		{"null is not empty", []map[string]*string{{"id": str("1"), "v": nil}}, []Change{{Table: "t", PrimaryKey: "id=1", Kind: Changed, Columns: []string{"v"}}}},
		{"new column", []map[string]*string{{"id": str("1"), "v": str("a"), "w": nil}}, []Change{{Table: "t", PrimaryKey: "id=1", Kind: Changed, Columns: []string{"w"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Diff(snapshot(t, s, base), snapshot(t, s, tc.after...))
			if err != nil {
				t.Fatal(err)
			}
			want := verify.EffectRestored
			if tc.want != nil {
				want = verify.EffectLeftOver
			}
			if got.Status != want || !reflect.DeepEqual(got.Changes, tc.want) {
				t.Fatalf("got %s %+v", got.Status, got.Changes)
			}
			if (got.Leftovers() == nil) != (tc.want == nil) {
				t.Fatalf("leftovers = %+v", got.Leftovers())
			}
		})
	}
}

func TestSecretsAreDetectedButNeverShown(t *testing.T) {
	s, err := New(nil, "t")
	if err != nil {
		t.Fatal(err)
	}
	first, second := "sk_test_"+"aaaaaaaa", "sk_test_"+"bbbbbbbb"
	record := func(v string) map[string]*string {
		return map[string]*string{"token": str(v), "password": str(v)}
	}
	before, after := s.empty(), s.empty()
	for snap, secret := range map[*Snapshot]string{before: first, after: second} {
		if err := s.add(snap, "t", []string{"token"}, record(secret)); err != nil {
			t.Fatal(err)
		}
	}
	report, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != verify.EffectLeftOver {
		t.Fatal("rotating one secret for another must not read as restored")
	}
	raw, err := json.Marshal([]any{report, report.Leftovers()})
	if err != nil {
		t.Fatal(err)
	}
	dump := string(raw) + fmt.Sprintf("%v %v", before.tables, after.tables)
	if strings.Contains(dump, first) || strings.Contains(dump, second) {
		t.Fatalf("secret leaked: %s", dump)
	}
}

func TestRejectsMisuse(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("expected error for no tables")
	}
	a, _ := New(nil, "t")
	b, _ := New(nil, "t")
	if _, err := Diff(a.empty(), b.empty()); err == nil {
		t.Fatal("expected error for snapshots of different Snapshotters")
	}
}

func TestCapturePostgres(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	schema := fmt.Sprintf("sagad_snap_%d", time.Now().UnixNano())
	exec := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, strings.ReplaceAll(sql, "S.", schema+".")); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE SCHEMA " + schema)
	defer exec("DROP SCHEMA " + schema + " CASCADE")
	exec(`CREATE TABLE S.orders (region text, id int, status text, paid_at timestamptz, note bytea, PRIMARY KEY (region, id) INCLUDE (status));
INSERT INTO S.orders VALUES ('eu', 1, 'delivered', now(), '\x01'), ('eu', 2, 'new', NULL, NULL);
CREATE TABLE S."Audit" (id int PRIMARY KEY);
CREATE TABLE S.nokey (id int)`)

	s, err := New(pool, schema+".orders", schema+".Audit")
	if err != nil {
		t.Fatal(err)
	}
	capture := func() *Snapshot {
		t.Helper()
		snap, err := s.Capture(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	diff := func(a, b *Snapshot) []Change {
		t.Helper()
		r, err := Diff(a, b)
		if err != nil {
			t.Fatal(err)
		}
		return r.Changes
	}

	before := capture()
	exec(`UPDATE S.orders SET status = 'disputed' WHERE id = 1`)
	exec(`UPDATE S.orders SET status = 'delivered' WHERE id = 1`)
	if got := diff(before, capture()); got != nil {
		t.Fatalf("undone update reported: %+v", got)
	}
	exec(`UPDATE S.orders SET status = 'disputed' WHERE id = 1;
DELETE FROM S.orders WHERE id = 2;
INSERT INTO S."Audit" VALUES (7)`)
	want := []Change{
		{Table: schema + ".Audit", PrimaryKey: "id=7", Kind: Added},
		{Table: schema + ".orders", PrimaryKey: "region=eu,id=1", Kind: Changed, Columns: []string{"status"}},
		{Table: schema + ".orders", PrimaryKey: "region=eu,id=2", Kind: Removed},
	}
	if got := diff(before, capture()); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}

	for _, table := range []string{schema + ".nokey", schema + ".missing"} {
		bad, err := New(pool, table)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bad.Capture(ctx); err == nil {
			t.Fatalf("%s: expected error", table)
		}
	}
}
