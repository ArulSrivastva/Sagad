// Package sqlitesnapshot captures rows of selected SQLite tables before and
// after an action and its undo, and reports what the undo left behind. It is
// the SQLite counterpart of packages/core/verify/pgsnapshot and is opt-in:
// nothing else in Sagad imports it.
//
// A snapshot holds no column values. Each row is kept as keyed digests, one per
// column, so a change to a secret column is still detected. The only values
// that appear in a Report are primary keys, which are passed through redact.
// The digest key is random and lives in the Snapshotter, so only snapshots of
// the same Snapshotter can be compared.
package sqlitesnapshot

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
	"github.com/ArulSrivastva/Sagad/packages/core/verify"
	_ "modernc.org/sqlite" // Register the CGO-free SQLite driver.
)

// columnsQuery lists a table's columns in definition order and says which of
// them form the primary key. pragma_table_info takes the table name and an
// optional schema; NULL means the table name is a bare name rather than a
// schema-qualified one.
const columnsQuery = `SELECT name, pk FROM pragma_table_info(?, NULLIF(?, '')) ORDER BY cid`

// Snapshotter captures a fixed list of tables.
type Snapshotter struct {
	db     *sql.DB
	tables []string
	key    []byte
}

// New returns a Snapshotter for tables, each written as "table" or
// "schema.table". Every table needs a primary key.
func New(db *sql.DB, tables ...string) (*Snapshotter, error) {
	if db == nil {
		return nil, errors.New("sqlitesnapshot: no database")
	}
	if len(tables) == 0 {
		return nil, errors.New("sqlitesnapshot: no tables listed")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("sqlitesnapshot: digest key: %w", err)
	}
	sorted := slices.Clone(tables)
	slices.Sort(sorted)
	return &Snapshotter{db: db, tables: slices.Compact(sorted), key: key}, nil
}

// Snapshot is the state of the listed tables at one instant.
type Snapshot struct {
	owner  *Snapshotter
	tables map[string]map[digest]row
}

type digest [sha256.Size]byte

type row struct {
	label   string // redacted primary key, for reports
	columns map[string]digest
}

// Capture reads every listed table in one read-only transaction, so the
// snapshot is taken at a single point in time. It does not change the database.
func (s *Snapshotter) Capture(ctx context.Context) (*Snapshot, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("sqlitesnapshot: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	snap := s.empty()
	for _, table := range s.tables {
		if err := s.captureTable(ctx, tx, snap, table); err != nil {
			return nil, fmt.Errorf("sqlitesnapshot: table %s: %w", table, err)
		}
	}
	return snap, nil
}

func (s *Snapshotter) empty() *Snapshot {
	snap := &Snapshot{owner: s, tables: make(map[string]map[digest]row, len(s.tables))}
	for _, table := range s.tables {
		snap.tables[table] = map[digest]row{}
	}
	return snap
}

func (s *Snapshotter) captureTable(ctx context.Context, tx *sql.Tx, snap *Snapshot, table string) error {
	name, schema := splitTable(table)
	cols, err := tx.QueryContext(ctx, columnsQuery, name, schema)
	if err != nil {
		return err
	}
	var columns, primary []string
	var col string
	var position int
	if err := forEachRow(cols, []any{&col, &position}, func() error {
		columns = append(columns, col)
		if position > 0 {
			primary = append(primary, col)
		}
		return nil
	}); err != nil {
		return err
	}
	if len(columns) == 0 {
		return errors.New("not found")
	}
	if len(primary) == 0 {
		return errors.New("has no primary key")
	}

	// quote() prints a value the same way every time whatever its type, and a
	// NULL stays a NULL here so it cannot collide with the text 'NULL'.
	selects := make([]string, len(columns))
	for i, c := range columns {
		q := quoteIdent(c)
		selects[i] = "CASE WHEN " + q + " IS NULL THEN NULL ELSE quote(" + q + ") END"
	}
	//nolint:gosec // identifiers are quoted by quoteIdent and qualified
	rows, err := tx.QueryContext(ctx, "SELECT "+strings.Join(selects, ", ")+" FROM "+qualified(name, schema))
	if err != nil {
		return err
	}
	values := make([]any, len(columns))
	dest := make([]any, len(columns))
	for i := range values {
		dest[i] = &values[i]
	}
	return forEachRow(rows, dest, func() error {
		record := make(map[string]*string, len(columns))
		for i, c := range columns {
			record[c] = asText(values[i])
		}
		return s.add(snap, table, primary, record)
	})
}

// add records one row, given as column name to text value (nil for NULL).
func (s *Snapshotter) add(snap *Snapshot, table string, primary []string, record map[string]*string) error {
	columns := make(map[string]digest, len(record))
	for name, value := range record {
		columns[name] = s.digest(value)
	}
	var id []byte
	labels := make([]string, 0, len(primary))
	for _, name := range primary {
		d := columns[name]
		id = append(id, d[:]...)
		shown := "NULL"
		if v := record[name]; v != nil {
			// ScrubAny redacts by column name, Scrub by the shape of the value.
			scrubbed, _ := redact.ScrubAny(map[string]any{name: *v}).(map[string]any)
			shown, _ = scrubbed[name].(string)
		}
		labels = append(labels, redact.Scrub(name+"="+shown))
	}
	key := digest(sha256.Sum256(id))
	if _, ok := snap.tables[table][key]; ok {
		return fmt.Errorf("primary key %s is not unique (inherited tables?)", strings.Join(labels, ","))
	}
	snap.tables[table][key] = row{label: strings.Join(labels, ","), columns: columns}
	return nil
}

// digest tells NULL apart from every string, including the empty one.
func (s *Snapshotter) digest(value *string) digest {
	mac := hmac.New(sha256.New, s.key)
	if value != nil {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(*value)))
		mac.Write(n[:])
		mac.Write([]byte(*value))
	}
	return digest(mac.Sum(nil))
}

// Kind says how a row differs from the first snapshot.
type Kind string

// The ways a row can be left over.
const (
	Added   Kind = "added"
	Removed Kind = "removed"
	Changed Kind = "changed"
)

// Change is one row the undo did not restore.
type Change struct {
	Table      string   `json:"table"`
	PrimaryKey string   `json:"primary_key"`
	Kind       Kind     `json:"kind"`
	Columns    []string `json:"columns,omitempty"` // for Changed rows
}

// Report is the difference between two snapshots.
type Report struct {
	Status  verify.EffectClass `json:"status"` // RESTORED or LEFT_OVER
	Tables  []string           `json:"tables"`
	Changes []Change           `json:"changes,omitempty"`
}

// Diff compares the state before the action with the state after its undo.
// Changes are ordered by table, then primary key.
func Diff(before, after *Snapshot) (*Report, error) {
	if before == nil || after == nil || before.owner != after.owner {
		return nil, errors.New("sqlitesnapshot: both snapshots must come from the same Snapshotter")
	}
	report := &Report{Status: verify.EffectRestored, Tables: slices.Clone(before.owner.tables)}
	for _, table := range before.owner.tables {
		old, cur := before.tables[table], after.tables[table]
		var changes []Change
		for key, was := range old {
			is, ok := cur[key]
			if !ok {
				changes = append(changes, Change{Table: table, PrimaryKey: was.label, Kind: Removed})
			} else if cols := changedColumns(was.columns, is.columns); len(cols) > 0 {
				changes = append(changes, Change{Table: table, PrimaryKey: was.label, Kind: Changed, Columns: cols})
			}
		}
		for key, is := range cur {
			if _, ok := old[key]; !ok {
				changes = append(changes, Change{Table: table, PrimaryKey: is.label, Kind: Added})
			}
		}
		slices.SortFunc(changes, func(a, b Change) int {
			return strings.Compare(a.PrimaryKey+string(a.Kind), b.PrimaryKey+string(b.Kind))
		})
		report.Changes = append(report.Changes, changes...)
	}
	if len(report.Changes) > 0 {
		report.Status = verify.EffectLeftOver
	}
	return report, nil
}

// changedColumns lists columns that differ, including added or dropped ones.
func changedColumns(a, b map[string]digest) []string {
	var out []string
	for name, d := range a {
		if other, ok := b[name]; !ok || other != d {
			out = append(out, name)
		}
	}
	for name := range b {
		if _, ok := a[name]; !ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// Leftovers returns the report in the form verify reports use, or nil when the
// tables were restored.
func (r *Report) Leftovers() *leftovers.Report {
	if len(r.Changes) == 0 {
		return nil
	}
	out := &leftovers.Report{Target: strings.Join(r.Tables, ","), ReasonCode: "RESIDUAL_STATE_AFTER_UNDO"}
	for _, c := range r.Changes {
		want, got := "unchanged row", "row "+string(c.Kind)
		switch c.Kind {
		case Added:
			want = "no row"
		case Removed:
			want = "row"
		case Changed:
			got = "changed columns: " + strings.Join(c.Columns, ", ")
		}
		out.ResidualDiffs = append(out.ResidualDiffs, leftovers.ResidualItem{
			Path: c.Table + "[" + c.PrimaryKey + "]", Want: want, Got: got,
		})
	}
	return out
}

// splitTable turns "table" or "schema.table" into its two parts, with an empty
// schema for a bare table name.
func splitTable(table string) (name, schema string) {
	if schema, name, found := strings.Cut(table, "."); found {
		return name, schema
	}
	return table, ""
}

// qualified names a table for a SELECT, quoting both parts.
func qualified(name, schema string) string {
	if schema == "" {
		return quoteIdent(name)
	}
	return quoteIdent(schema) + "." + quoteIdent(name)
}

// quoteIdent quotes an SQLite identifier, doubling any embedded quote.
func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// forEachRow scans each row into dest and calls fn, closing rows afterwards.
func forEachRow(rows *sql.Rows, dest []any, fn func() error) error {
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		if err := fn(); err != nil {
			return err
		}
	}
	return rows.Err()
}

// asText converts a scanned SQLite value to the text a digest is taken over.
// A NULL stays nil; every other value is the text quote() produced.
func asText(value any) *string {
	switch v := value.(type) {
	case nil:
		return nil
	case []byte:
		s := string(v)
		return &s
	case string:
		return &v
	default:
		s := fmt.Sprint(v)
		return &s
	}
}
