// Package pgsnapshot captures rows of selected PostgreSQL tables before and
// after an action and its undo, and reports what the undo left behind. It is
// opt-in: nothing else in Sagad imports it.
//
// A snapshot holds no column values. Each row is kept as keyed digests, one per
// column, so a change to a secret column is still detected. The only values
// that appear in a Report are primary keys, which are passed through redact.
// The digest key is random and lives in the Snapshotter, so only snapshots of
// the same Snapshotter can be compared.
package pgsnapshot

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
	"github.com/ArulSrivastva/Sagad/packages/core/verify"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// sessionSettings pins how values print, so a server or role default cannot
// make an unchanged row look changed. row_security=off turns a policy that
// would hide rows into an error instead of a partial snapshot.
const sessionSettings = `SET LOCAL TimeZone = 'UTC';
SET LOCAL DateStyle = 'ISO, YMD';
SET LOCAL IntervalStyle = 'postgres';
SET LOCAL extra_float_digits = 1;
SET LOCAL bytea_output = 'hex';
SET LOCAL row_security = off`

const columnsQuery = `SELECT a.attname,
       EXISTS (SELECT 1 FROM pg_index i, generate_series(0, i.indnkeyatts - 1) g
               WHERE i.indrelid = a.attrelid AND i.indisprimary AND i.indkey[g] = a.attnum)
  FROM pg_attribute a
 WHERE a.attrelid = to_regclass($1) AND a.attnum > 0 AND NOT a.attisdropped
 ORDER BY a.attnum`

// Snapshotter captures a fixed list of tables.
type Snapshotter struct {
	pool   *pgxpool.Pool
	tables []string
	key    []byte
}

// New returns a Snapshotter for tables, each written as "table" or
// "schema.table" with the names exactly as PostgreSQL stores them. Every table
// needs a primary key.
func New(pool *pgxpool.Pool, tables ...string) (*Snapshotter, error) {
	if len(tables) == 0 {
		return nil, errors.New("pgsnapshot: no tables listed")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("pgsnapshot: digest key: %w", err)
	}
	sorted := slices.Clone(tables)
	slices.Sort(sorted)
	return &Snapshotter{pool: pool, tables: slices.Compact(sorted), key: key}, nil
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

// Capture reads every listed table in one read-only, repeatable-read
// transaction. It does not change the database.
func (s *Snapshotter) Capture(ctx context.Context) (*Snapshot, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("pgsnapshot: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, sessionSettings); err != nil {
		return nil, fmt.Errorf("pgsnapshot: session settings: %w", err)
	}
	snap := s.empty()
	for _, table := range s.tables {
		if err := s.captureTable(ctx, tx, snap, table); err != nil {
			return nil, fmt.Errorf("pgsnapshot: table %s: %w", table, err)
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

func (s *Snapshotter) captureTable(ctx context.Context, tx pgx.Tx, snap *Snapshot, table string) error {
	// Identifiers cannot be query parameters, so they are quoted by pgx.
	name := pgx.Identifier(strings.SplitN(table, ".", 2)).Sanitize()
	cols, err := tx.Query(ctx, columnsQuery, name)
	if err != nil {
		return err
	}
	var columns, primary, selects []string
	var col string
	var isPrimary bool
	if _, err := pgx.ForEachRow(cols, []any{&col, &isPrimary}, func() error {
		columns = append(columns, col)
		selects = append(selects, pgx.Identifier{col}.Sanitize()+"::text")
		if isPrimary {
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

	rows, err := tx.Query(ctx, "SELECT "+strings.Join(selects, ", ")+" FROM "+name)
	if err != nil {
		return err
	}
	values := make([]*string, len(columns))
	dest := make([]any, len(columns))
	for i := range values {
		dest[i] = &values[i]
	}
	_, err = pgx.ForEachRow(rows, dest, func() error {
		record := make(map[string]*string, len(columns))
		for i, c := range columns {
			record[c] = values[i]
		}
		return s.add(snap, table, primary, record)
	})
	return err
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
		return nil, errors.New("pgsnapshot: both snapshots must come from the same Snapshotter")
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
