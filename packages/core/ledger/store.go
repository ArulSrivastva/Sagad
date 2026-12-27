package ledger

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrNotFound is returned when a requested row does not exist.
	ErrNotFound = errors.New("ledger: record not found")
	// ErrAlreadyExists is returned on primary-key or unique-constraint violations.
	ErrAlreadyExists = errors.New("ledger: record already exists")
	// ErrConflict is returned on optimistic/serialization conflicts.
	ErrConflict = errors.New("ledger: transaction conflict")
	// ErrSerializationFailure wraps ErrConflict for PostgreSQL SQLSTATE 40001 retries.
	ErrSerializationFailure = fmt.Errorf("%w: serialization failure (40001)", ErrConflict)
	// ErrConstraintViolation is returned on foreign-key or CHECK constraint violations.
	ErrConstraintViolation = errors.New("ledger: constraint violation")
)

// Run represents a row in the runs table.
type Run struct {
	RunID         string
	Status        string
	Mode          string
	AgentID       string
	NextStepSeq   int
	PolicyVersion string
	OnFailure     string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Step represents a row in the steps table.
type Step struct {
	ID                       string
	RunID                    string
	StepSeq                  int
	ToolName                 string
	Reversibility            string
	State                    string
	ForwardIdempotencyKey    string
	CompensateIdempotencyKey string
	ClientCallKey            string
	InputJSON                []byte
	OutputJSON               []byte
	LeaseOwner               string
	LeaseExpiresAt           *time.Time
	GateExpiresAt            *time.Time
	UndoDeadlineAt           *time.Time
	CreatedAt                time.Time
	UpdatedAt                time.Time
}

// ToolBreaker represents a persisted row in tool_circuit_breakers.
type ToolBreaker struct {
	ToolName                string     `json:"tool_name"`
	State                   string     `json:"state"`
	ConsecutiveUndoFailures int        `json:"consecutive_undo_failures"`
	Threshold               int        `json:"threshold"`
	TrippedAt               *time.Time `json:"tripped_at,omitempty"`
	LastErrorRedacted       string     `json:"last_error_redacted,omitempty"`
	UpdatedAt               time.Time  `json:"updated_at"`
}

// ToolBreakerAudit records an operator manual reset of a tripped circuit breaker.
type ToolBreakerAudit struct {
	ID                 string    `json:"id"`
	ToolName           string    `json:"tool_name"`
	ResetAt            time.Time `json:"reset_at"`
	Actor              string    `json:"actor"`
	Reason             string    `json:"reason"`
	VerifiedByManifest string    `json:"verified_by_manifest,omitempty"`
	Forced             bool      `json:"forced"`
}

// PreSnapshot represents a row in the pre_snapshots table.
type PreSnapshot struct {
	ID          string
	RunID       string
	StepSeq     int
	PayloadJSON []byte
	CapturedAt  time.Time
}

// OutboxEntry represents a row in the outbox_queue table.
type OutboxEntry struct {
	ID             string
	RunID          string
	StepSeq        int
	Status         string
	DispatchAfter  time.Time
	LeaseOwner     string
	LeaseExpiresAt *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// DLQEntry represents a row in the dlq_entries table.
type DLQEntry struct {
	ID                string
	RunID             string
	StepSeq           int
	Reason            string
	ExpectedStateJSON []byte
	ObservedStateJSON []byte
	ErrorDetail       string
	ResolvedAt        *time.Time
	ResolutionNote    string
	CreatedAt         time.Time
}

// AuditEvent represents a row in the audit_events table.
type AuditEvent struct {
	ID          string
	RunID       string
	Seq         int
	StepSeq     int
	StateFrom   string
	StateTo     string
	PayloadJSON []byte
	PrevHash    string
	EventHash   string
	CreatedAt   time.Time
}

// LedgerStore defines the lifecycle and transactional boundary for run-ledger.
// Dialect-specific implementations live in sqlite.go and postgres.go.
type LedgerStore interface {
	MigrateUp(ctx context.Context) error
	MigrateDown(ctx context.Context) error
	Close() error

	// WithTx executes fn inside a single atomic transaction
	// (SERIALIZABLE in PostgreSQL, BEGIN IMMEDIATE in SQLite WAL).
	WithTx(ctx context.Context, fn func(tx Tx) error) error
}

// Tx exposes strictly parameterized CRUD methods scoped to a single transaction.
type Tx interface {
	CreateRun(ctx context.Context, r *Run) error
	GetRun(ctx context.Context, runID string) (*Run, error)
	ListRuns(ctx context.Context, limit int) ([]*Run, error)
	UpdateRunStatus(ctx context.Context, runID, status string, updatedAt time.Time) error
	AllocateNextStepSeq(ctx context.Context, runID string, updatedAt time.Time) (int, error)

	CreateStep(ctx context.Context, s *Step) error
	GetStep(ctx context.Context, runID string, stepSeq int) (*Step, error)
	GetStepByClientCallKey(ctx context.Context, runID, clientCallKey string) (*Step, error)
	ListSteps(ctx context.Context, runID string) ([]*Step, error)
	UpdateStepState(ctx context.Context, runID string, stepSeq int, state string, outputJSON []byte, updatedAt time.Time) error
	SetStepGateExpiry(ctx context.Context, runID string, stepSeq int, expiresAt *time.Time, updatedAt time.Time) error
	SetStepUndoDeadline(ctx context.Context, runID string, stepSeq int, deadline *time.Time, updatedAt time.Time) error
	ListExpiredGateSteps(ctx context.Context, now time.Time, limit int) ([]*Step, error)
	AcquireStepLease(ctx context.Context, runID string, stepSeq int, owner string, now, leaseUntil time.Time) error
	ClearStepLease(ctx context.Context, runID string, stepSeq int, owner string, updatedAt time.Time) error
	ListExpiredStepLeases(ctx context.Context, states []string, now time.Time, limit int) ([]*Step, error)

	GetToolBreaker(ctx context.Context, toolName string) (*ToolBreaker, error)
	UpsertToolBreaker(ctx context.Context, b *ToolBreaker) error
	ListToolBreakers(ctx context.Context) ([]*ToolBreaker, error)
	RecordToolBreakerReset(ctx context.Context, entry *ToolBreakerAudit) error
	ListToolBreakerAudits(ctx context.Context, toolName string) ([]*ToolBreakerAudit, error)

	SavePreSnapshot(ctx context.Context, snap *PreSnapshot) error
	GetPreSnapshot(ctx context.Context, runID string, stepSeq int) (*PreSnapshot, error)

	EnqueueOutbox(ctx context.Context, entry *OutboxEntry) error
	GetOutboxByStep(ctx context.Context, runID string, stepSeq int) (*OutboxEntry, error)
	ClaimOutboxBatch(ctx context.Context, workerID string, now, leaseUntil time.Time, limit int) ([]*OutboxEntry, error)
	UpdateOutboxStatus(ctx context.Context, id, status string, updatedAt time.Time) error
	CancelRunOutbox(ctx context.Context, runID string, updatedAt time.Time) (int64, error)

	CreateDLQEntry(ctx context.Context, entry *DLQEntry) error
	GetDLQEntry(ctx context.Context, id string) (*DLQEntry, error)
	ListDLQEntries(ctx context.Context, unresolvedOnly bool) ([]*DLQEntry, error)
	ResolveDLQEntry(ctx context.Context, id string, resolvedAt time.Time, note string) error

	AppendAuditEvent(ctx context.Context, ev *AuditEvent) error
	GetLatestAuditEvent(ctx context.Context, runID string) (*AuditEvent, error)
	ListAuditEvents(ctx context.Context, runID string) ([]*AuditEvent, error)
}

// nullableJSON converts nil or empty byte slices to SQL NULL so pgx/v5 never
// rejects []byte{} when writing to a nullable JSONB column.
func nullableJSON(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// nonEmptyJSON normalizes nil or empty byte slices to "{}" for NOT NULL JSONB columns.
func nonEmptyJSON(b []byte) []byte {
	if len(b) == 0 {
		return []byte("{}")
	}
	return b
}

// nullableString converts an empty string to SQL NULL for optional text columns.
func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// nullableTimePtr converts a nil *time.Time to SQL NULL, preserving UTC otherwise.
func nullableTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// nullableUnixNano converts a nil *time.Time to SQL NULL for SQLite INTEGER timestamps.
func nullableUnixNano(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().UnixNano()
}
