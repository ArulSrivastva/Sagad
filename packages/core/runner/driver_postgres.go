package runner

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresDriver executes strictly parameterized PostgreSQL queries via pgxpool.
type PostgresDriver struct {
	pool *pgxpool.Pool
}

// NewPostgresDriver wraps an existing pgxpool.Pool.
func NewPostgresDriver(pool *pgxpool.Pool) *PostgresDriver {
	return &PostgresDriver{pool: pool}
}

// ExecutePreflight runs a parameterized SELECT query returning a single row.
func (d *PostgresDriver) ExecutePreflight(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	if err := checkSQLSafety(req.Operation.SQL); err != nil {
		return nil, err
	}
	args, err := resolveSQLParams(req.Operation.Params, req.Context)
	if err != nil {
		return nil, err
	}
	callCtx, cancel := withOpTimeout(ctx, req.Operation.TimeoutMs)
	defer cancel()

	rows, err := d.pool.Query(callCtx, req.Operation.SQL, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: preflight returned zero rows", ErrNonRetryable)
	}

	colMap, err := rowToMap(rows)
	if err != nil {
		return nil, err
	}
	return &ExecResult{
		Extracted:    applyExtract(colMap, req.Operation.Extract),
		RowsAffected: 1,
		RedactedSummary: map[string]any{
			"phase": "preflight",
		},
	}, nil
}

// ExecuteForward runs a parameterized INSERT/UPDATE/DELETE query (with optional RETURNING).
func (d *PostgresDriver) ExecuteForward(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	return d.execMutation(ctx, req, "forward", false)
}

// ExecuteCompensate runs a parameterized compensating SQL query and raises
// ErrDriftDetected immediately if strict_cas is active and RowsAffected == 0.
func (d *PostgresDriver) ExecuteCompensate(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	strictCAS := req.Manifest.Spec.DriftCheck != nil && req.Manifest.Spec.DriftCheck.Mode == "strict_cas"
	return d.execMutation(ctx, req, "compensate", strictCAS)
}

func (d *PostgresDriver) execMutation(ctx context.Context, req ExecRequest, phase string, strictCAS bool) (*ExecResult, error) {
	if err := checkSQLSafety(req.Operation.SQL); err != nil {
		return nil, err
	}
	args, err := resolveSQLParams(req.Operation.Params, req.Context)
	if err != nil {
		return nil, err
	}
	callCtx, cancel := withOpTimeout(ctx, req.Operation.TimeoutMs)
	defer cancel()

	if len(req.Operation.Extract) > 0 && strings.Contains(strings.ToUpper(req.Operation.SQL), "RETURNING") {
		rows, err := d.pool.Query(callCtx, req.Operation.SQL, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()

		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return nil, err
			}
			if strictCAS {
				return nil, fmt.Errorf("%w: strict_cas %s affected 0 rows", ErrDriftDetected, phase)
			}
			return &ExecResult{Extracted: map[string]any{}, RowsAffected: 0}, nil
		}
		colMap, err := rowToMap(rows)
		if err != nil {
			return nil, err
		}
		return &ExecResult{
			Extracted:       applyExtract(colMap, req.Operation.Extract),
			RowsAffected:    1,
			RedactedSummary: map[string]any{"phase": phase, "rows_affected": 1},
		}, nil
	}

	tag, err := d.pool.Exec(callCtx, req.Operation.SQL, args...)
	if err != nil {
		return nil, err
	}
	affected := tag.RowsAffected()
	if strictCAS && affected == 0 {
		return nil, fmt.Errorf("%w: strict_cas %s affected 0 rows", ErrDriftDetected, phase)
	}
	return &ExecResult{
		Extracted:       map[string]any{},
		RowsAffected:    affected,
		RedactedSummary: map[string]any{"phase": phase, "rows_affected": affected},
	}, nil
}

func checkSQLSafety(sqlText string) error {
	if strings.Contains(sqlText, "{{") || strings.Contains(sqlText, "}}") {
		return fmt.Errorf("%w: raw template interpolation forbidden in postgres SQL", ErrNonRetryable)
	}
	return nil
}

func resolveSQLParams(params []string, tc TemplateContext) ([]any, error) {
	args := make([]any, 0, len(params))
	for _, p := range params {
		val, err := RenderTemplate(p, tc)
		if err != nil {
			return nil, fmt.Errorf("%w: resolve sql param %q: %v", ErrNonRetryable, p, err)
		}
		args = append(args, val)
	}
	return args, nil
}

func rowToMap(rows pgx.Rows) (map[string]any, error) {
	vals, err := rows.Values()
	if err != nil {
		return nil, err
	}
	descs := rows.FieldDescriptions()
	out := make(map[string]any, len(descs))
	for i, d := range descs {
		out[d.Name] = vals[i]
	}
	return out, nil
}

func withOpTimeout(ctx context.Context, timeoutMs int) (context.Context, context.CancelFunc) {
	if timeoutMs <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
}

func applyExtract(row map[string]any, extract map[string]string) map[string]any {
	if len(extract) == 0 {
		return row
	}
	out := make(map[string]any, len(extract))
	for k, path := range extract {
		if val, err := ExtractDotPath(row, path); err == nil {
			out[k] = val
		}
	}
	return out
}
