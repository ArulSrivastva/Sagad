// Package watch provides Watch-Only Shadow Mode: a transparent, non-blocking
// HTTP/MCP observation proxy that records live agent/service traffic, detects
// mutating calls without verified undo paths, and emits readiness coverage reports.
package watch

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
	_ "modernc.org/sqlite" // Register pure-Go SQLite driver.
)

// CallClass identifies whether an observed request is read-only or mutating.
type CallClass string

const (
	ClassRead  CallClass = "READ"
	ClassWrite CallClass = "WRITE"
)

// UndoCoverage records whether an observed call has a verified rollback contract.
type UndoCoverage string

const (
	CoverageVerifiedUndo   UndoCoverage = "VERIFIED_UNDO"
	CoverageUnverifiedUndo UndoCoverage = "UNVERIFIED_UNDO"
	CoverageNoUndo         UndoCoverage = "NO_UNDO"
)

// Event represents one observed HTTP/MCP call persisted in the watch ledger.
type Event struct {
	ObservedAt     time.Time    `json:"observed_at"`
	Method         string       `json:"method"`
	ToolName       string       `json:"tool_name"`
	TargetPath     string       `json:"target_path"`
	Classification CallClass    `json:"classification"`
	UndoCoverage   UndoCoverage `json:"undo_coverage"`
	StatusCode     int          `json:"status_code"`
	RedactedDetail string       `json:"redacted_detail,omitempty"`
}

// Store persists observed watch_events in SQLite WAL.
type Store struct {
	db *sql.DB
}

// OpenStore opens (or creates) a SQLite WAL database at path and ensures schema exists.
func OpenStore(ctx context.Context, path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("watch: watch database path is required")
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	dsn := path + sep + "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("watch: open sqlite: %w", err)
	}
	// SQLite single-writer pool invariant prevents SQLITE_BUSY under concurrent flushes.
	db.SetMaxOpenConns(1)

	const ddl = `
CREATE TABLE IF NOT EXISTS watch_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	observed_at TEXT NOT NULL,
	method TEXT NOT NULL,
	tool_name TEXT NOT NULL,
	target_path TEXT NOT NULL,
	classification TEXT NOT NULL CHECK(classification IN ('READ','WRITE')),
	undo_coverage TEXT NOT NULL CHECK(undo_coverage IN ('VERIFIED_UNDO','UNVERIFIED_UNDO','NO_UNDO')),
	status_code INTEGER NOT NULL,
	redacted_detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_watch_events_observed_at ON watch_events(observed_at);
`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("watch: init schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Record persists one sanitized Event into watch_events.
func (s *Store) Record(ctx context.Context, ev Event) error {
	if s == nil || s.db == nil {
		return errors.New("watch: store is closed")
	}
	ts := ev.ObservedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO watch_events (
	observed_at, method, tool_name, target_path, classification, undo_coverage, status_code, redacted_detail
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ts.Format(time.RFC3339Nano),
		strings.ToUpper(strings.TrimSpace(ev.Method)),
		redact.Scrub(ev.ToolName),
		redact.Scrub(ev.TargetPath),
		string(ev.Classification),
		string(ev.UndoCoverage),
		ev.StatusCode,
		redact.Scrub(ev.RedactedDetail),
	)
	return err
}

// EndpointSummary aggregates call counts by endpoint/tool + coverage state.
type EndpointSummary struct {
	Method       string       `json:"method"`
	ToolName     string       `json:"tool_name,omitempty"`
	TargetPath   string       `json:"target_path"`
	UndoCoverage UndoCoverage `json:"undo_coverage"`
	Calls        int          `json:"calls"`
}

// Summary aggregates watch readiness metrics over a lookback window.
type Summary struct {
	Since                string            `json:"since"`
	TotalCalls           int               `json:"total_calls"`
	ReadCalls            int               `json:"read_calls"`
	WriteCalls           int               `json:"write_calls"`
	VerifiedWriteCalls   int               `json:"verified_write_calls"`
	UnverifiedWriteCalls int               `json:"unverified_write_calls"`
	NoUndoWriteCalls     int               `json:"no_undo_write_calls"`
	WriteEndpointTotal   int               `json:"write_endpoint_total"`
	WriteEndpointCovered int               `json:"write_endpoint_covered"`
	CoveragePercent      float64           `json:"coverage_percent"`
	Endpoints            []EndpointSummary `json:"endpoints,omitempty"`
	UncoveredEndpoints   []EndpointSummary `json:"uncovered_endpoints,omitempty"`
}

// Summarize computes a readiness summary over the given lookback window (or all events if since <= 0).
func (s *Store) Summarize(ctx context.Context, since time.Duration) (*Summary, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("watch: store is closed")
	}
	query := `SELECT method, tool_name, target_path, classification, undo_coverage FROM watch_events`
	var args []any
	sinceLabel := "all"
	if since > 0 {
		cutoff := time.Now().UTC().Add(-since).Format(time.RFC3339Nano)
		query += ` WHERE observed_at >= ?`
		args = append(args, cutoff)
		sinceLabel = since.String()
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("watch: query events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	type epKey struct {
		method   string
		tool     string
		path     string
		coverage UndoCoverage
	}
	epCounts := map[epKey]int{}
	uniqueWriteEndpoints := map[string]bool{}
	coveredWriteEndpoints := map[string]bool{}

	sum := &Summary{Since: sinceLabel}
	for rows.Next() {
		var method, tool, path, classStr, covStr string
		if scanErr := rows.Scan(&method, &tool, &path, &classStr, &covStr); scanErr != nil {
			return nil, scanErr
		}
		sum.TotalCalls++
		class := CallClass(classStr)
		cov := UndoCoverage(covStr)
		if class == ClassRead {
			sum.ReadCalls++
			continue
		}
		sum.WriteCalls++
		switch cov {
		case CoverageVerifiedUndo:
			sum.VerifiedWriteCalls++
		case CoverageUnverifiedUndo:
			sum.UnverifiedWriteCalls++
		default:
			cov = CoverageNoUndo
			sum.NoUndoWriteCalls++
		}
		epID := method + " " + tool + " " + path
		uniqueWriteEndpoints[epID] = true
		if cov == CoverageVerifiedUndo {
			coveredWriteEndpoints[epID] = true
		}
		epCounts[epKey{method: method, tool: tool, path: path, coverage: cov}]++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	sum.WriteEndpointTotal = len(uniqueWriteEndpoints)
	sum.WriteEndpointCovered = len(coveredWriteEndpoints)
	if sum.WriteEndpointTotal > 0 {
		sum.CoveragePercent = float64(sum.WriteEndpointCovered) * 100.0 / float64(sum.WriteEndpointTotal)
	} else {
		sum.CoveragePercent = 100.0
	}

	for k, cnt := range epCounts {
		item := EndpointSummary{
			Method:       k.method,
			ToolName:     k.tool,
			TargetPath:   k.path,
			UndoCoverage: k.coverage,
			Calls:        cnt,
		}
		sum.Endpoints = append(sum.Endpoints, item)
		if k.coverage != CoverageVerifiedUndo {
			sum.UncoveredEndpoints = append(sum.UncoveredEndpoints, item)
		}
	}
	sort.Slice(sum.Endpoints, func(i, j int) bool {
		if sum.Endpoints[i].Calls != sum.Endpoints[j].Calls {
			return sum.Endpoints[i].Calls > sum.Endpoints[j].Calls
		}
		return sum.Endpoints[i].TargetPath < sum.Endpoints[j].TargetPath
	})
	sort.Slice(sum.UncoveredEndpoints, func(i, j int) bool {
		if sum.UncoveredEndpoints[i].Calls != sum.UncoveredEndpoints[j].Calls {
			return sum.UncoveredEndpoints[i].Calls > sum.UncoveredEndpoints[j].Calls
		}
		return sum.UncoveredEndpoints[i].TargetPath < sum.UncoveredEndpoints[j].TargetPath
	})
	return sum, nil
}

// ExportEvents returns observed write events without verified undo coverage.
func (s *Store) ExportEvents(ctx context.Context, since time.Duration) ([]Event, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("watch: store is closed")
	}

	query := `
SELECT observed_at, method, tool_name, target_path,
       classification, undo_coverage, status_code, redacted_detail
FROM watch_events
WHERE classification = ?
  AND undo_coverage != ?
`
	args := []any{string(ClassWrite), string(CoverageVerifiedUndo)}

	if since > 0 {
		cutoff := time.Now().UTC().Add(-since).Format(time.RFC3339Nano)
		query += ` AND observed_at >= ?`
		args = append(args, cutoff)
	}

	query += ` ORDER BY observed_at ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("watch: export events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	events := make([]Event, 0)

	for rows.Next() {
		var ev Event
		var observedAt string
		var classification, coverage string

		if err := rows.Scan(
			&observedAt,
			&ev.Method,
			&ev.ToolName,
			&ev.TargetPath,
			&classification,
			&coverage,
			&ev.StatusCode,
			&ev.RedactedDetail,
		); err != nil {
			return nil, err
		}

		ev.ObservedAt, err = time.Parse(time.RFC3339Nano, observedAt)
		if err != nil {
			return nil, fmt.Errorf("watch: parse observed_at: %w", err)
		}

		ev.Classification = CallClass(classification)
		ev.UndoCoverage = UndoCoverage(coverage)

		ev.Method = redact.Scrub(ev.Method)
		ev.ToolName = redact.Scrub(ev.ToolName)
		ev.TargetPath = redact.Scrub(ev.TargetPath)
		ev.RedactedDetail = redact.Scrub(ev.RedactedDetail)

		events = append(events, ev)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	return events, nil
}
