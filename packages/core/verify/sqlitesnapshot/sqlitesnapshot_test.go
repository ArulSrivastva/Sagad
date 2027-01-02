package sqlitesnapshot

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func str(s string) *string { return &s }

// openDB returns a private in-memory database for one test.
func openDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := "file:" + strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()) + "?mode=memory&cache=shared"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func exec(t *testing.T, db *sql.DB, statements ...string) {
	t.Helper()
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

// snapshot builds a one-table snapshot keyed by id, without reading a database.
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
	s, err := New(openDB(t), "t")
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
			if leftovers := got.Leftovers(); (leftovers == nil) != (tc.want == nil) {
				t.Fatalf("Leftovers() = %v, want nil: %v", leftovers, tc.want == nil)
			}
		})
	}
}

// TestCaptureRoundTrip checks the whole path against a real SQLite database:
// an undo that restores the rows reports RESTORED, and one that does not
// reports exactly the rows that changed.
func TestCaptureRoundTrip(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	exec(t, db,
		`CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT, note TEXT)`,
		`INSERT INTO orders (id, status, note) VALUES (1, 'paid', 'first'), (2, 'paid', NULL)`,
	)
	s, err := New(db, "orders")
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.Capture(ctx)
	if err != nil {
		t.Fatalf("capture before: %v", err)
	}

	// An undo that puts every row back.
	exec(t, db,
		`INSERT INTO orders (id, status, note) VALUES (3, 'refunded', 'third')`,
		`UPDATE orders SET status = 'refunded' WHERE id = 1`,
		`DELETE FROM orders WHERE id = 3`,
		`UPDATE orders SET status = 'paid' WHERE id = 1`,
	)
	restored, err := s.Capture(ctx)
	if err != nil {
		t.Fatalf("capture after restore: %v", err)
	}
	report, err := Diff(before, restored)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != verify.EffectRestored || len(report.Changes) != 0 {
		t.Fatalf("a restored database reported %s %+v", report.Status, report.Changes)
	}

	// An undo that leaves a changed row and a stray row behind.
	exec(t, db,
		`UPDATE orders SET note = 'left over' WHERE id = 2`,
		`INSERT INTO orders (id, status, note) VALUES (9, 'paid', 'stray')`,
	)
	broken, err := s.Capture(ctx)
	if err != nil {
		t.Fatalf("capture after undo: %v", err)
	}
	report, err = Diff(before, broken)
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{
		{Table: "orders", PrimaryKey: "id=2", Kind: Changed, Columns: []string{"note"}},
		{Table: "orders", PrimaryKey: "id=9", Kind: Added},
	}
	if report.Status != verify.EffectLeftOver || !reflect.DeepEqual(report.Changes, want) {
		t.Fatalf("got %s %+v, want %+v", report.Status, report.Changes, want)
	}
	if leftovers := report.Leftovers(); leftovers == nil || len(leftovers.ResidualDiffs) != 2 {
		t.Fatalf("Leftovers() = %+v", leftovers)
	}
}

// TestCaptureTellsNullFromEmptyString checks the value that a plain text cast
// would fold together.
func TestCaptureTellsNullFromEmptyString(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	exec(t, db,
		`CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)`,
		`INSERT INTO notes (id, body) VALUES (1, NULL)`,
	)
	s, err := New(db, "notes")
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, `UPDATE notes SET body = '' WHERE id = 1`)
	after, err := s.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	report, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{{Table: "notes", PrimaryKey: "id=1", Kind: Changed, Columns: []string{"body"}}}
	if !reflect.DeepEqual(report.Changes, want) {
		t.Fatalf("got %+v, want %+v", report.Changes, want)
	}
}

// TestCaptureKeepsSecretsOutOfTheReport checks that no column value reaches the
// report: rows are compared by digest and only the primary key is shown.
func TestCaptureKeepsSecretsOutOfTheReport(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	exec(t, db,
		`CREATE TABLE accounts (id INTEGER PRIMARY KEY, password TEXT)`,
		`INSERT INTO accounts (id, password) VALUES (1, 'hunter2-synthetic')`,
	)
	s, err := New(db, "accounts")
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, `UPDATE accounts SET password = 'correct-horse-synthetic' WHERE id = 1`)
	after, err := s.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	report, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hunter2-synthetic", "correct-horse-synthetic"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("report leaks %q: %s", secret, encoded)
		}
	}
	if !strings.Contains(string(encoded), `"password"`) {
		t.Fatalf("the changed column is not named: %s", encoded)
	}
}

func TestNewRejectsBadInput(t *testing.T) {
	db := openDB(t)
	if _, err := New(db); err == nil {
		t.Fatal("no tables: want an error")
	}
	if _, err := New(nil, "t"); err == nil {
		t.Fatal("no database: want an error")
	}
}

func TestCaptureRejectsMissingTablesAndKeys(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	exec(t, db, `CREATE TABLE keyless (a TEXT, b TEXT)`)
	for _, tc := range []struct{ table, want string }{
		{"missing", "not found"},
		{"keyless", "has no primary key"},
	} {
		t.Run(tc.table, func(t *testing.T) {
			s, err := New(db, tc.table)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Capture(ctx); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestDiffRejectsDifferentSnapshotter checks that two snapshot keys are never
// compared, because their digests are not comparable.
func TestDiffRejectsDifferentSnapshotter(t *testing.T) {
	db := openDB(t)
	first, err := New(db, "t")
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(db, "t")
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, first, map[string]*string{"id": str("1")})
	after := snapshot(t, second, map[string]*string{"id": str("1")})
	if _, err := Diff(before, after); err == nil {
		t.Fatal("want an error for snapshots from different Snapshotters")
	}
}
