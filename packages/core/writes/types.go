// Package writes captures every committed row write in a disposable PostgreSQL
// test database via triggers, normalises generated IDs and volatile columns,
// and compares runs against an approved repository baseline.
package writes

import "time"

// Verdict classifies a write-diff check outcome.
type Verdict string

const (
	VerdictPass          Verdict = "PASS"
	VerdictChanged       Verdict = "CHANGED"
	VerdictFail          Verdict = "FAIL"
	VerdictUnverified    Verdict = "UNVERIFIED"
	VerdictNoRetry       Verdict = "NO_RETRY"
	VerdictClaimMismatch Verdict = "CLAIM_MISMATCH"
)

// JournalRow is a single committed row change (or TRUNCATE) recorded by triggers.
type JournalRow struct {
	Seq        int64          `json:"seq"`
	TxID       string         `json:"txid"`
	Table      string         `json:"table"`
	Op         string         `json:"op"` // INSERT, UPDATE, DELETE, TRUNCATE
	PK         map[string]any `json:"pk,omitempty"`
	OldRow     map[string]any `json:"old_row,omitempty"`
	NewRow     map[string]any `json:"new_row,omitempty"`
	CapturedAt time.Time      `json:"captured_at,omitempty"`
}

// NormalizedWrite is a deterministic, redacted write entry stored in baselines.
type NormalizedWrite struct {
	Table  string         `json:"table"`
	Op     string         `json:"op"`
	PK     map[string]any `json:"pk,omitempty"`
	OldRow map[string]any `json:"old_row,omitempty"`
	NewRow map[string]any `json:"new_row,omitempty"`
}

// Baseline is an approved snapshot of expected normalized writes for one scenario.
type Baseline struct {
	Name        string            `json:"name"`
	CatalogHash string            `json:"catalog_hash,omitempty"`
	IgnoreCols  []string          `json:"ignore_cols,omitempty"`
	MaskCols    []string          `json:"mask_cols,omitempty"`
	Writes      []NormalizedWrite `json:"writes"`
	Summary     map[string]int    `json:"summary"`
	RecordedAt  string            `json:"recorded_at"`
}

// WriteCountDiff summarizes count changes for a single (table, op) key.
type WriteCountDiff struct {
	Table    string `json:"table"`
	Op       string `json:"op"`
	Expected int    `json:"expected"`
	Seen     int    `json:"seen"`
}

// CheckResult is the complete outcome of `sagactl writes check`.
type CheckResult struct {
	Name         string            `json:"name"`
	Verdict      Verdict           `json:"verdict"`
	Fault        string            `json:"fault,omitempty"`
	Reason       string            `json:"reason,omitempty"`
	NoRetry      bool              `json:"no_retry,omitempty"`
	CountDiffs   []WriteCountDiff  `json:"count_diffs,omitempty"`
	Added        []NormalizedWrite `json:"added,omitempty"`
	Removed      []NormalizedWrite `json:"removed,omitempty"`
	Expected     int               `json:"expected_writes"`
	Seen         int               `json:"seen_writes"`
	Caveat       string            `json:"caveat"`
	Writes       []NormalizedWrite `json:"writes,omitempty"`
}

// ExitCode returns 0 on PASS and 2 on CHANGED/FAIL/UNVERIFIED.
func (r *CheckResult) ExitCode() int {
	if r.Verdict == VerdictPass {
		return 0
	}
	return 2
}

// InstallOptions configures trigger journal installation on a disposable test DB.
type InstallOptions struct {
	// Disposable MUST be true or Install refuses to modify the database.
	Disposable bool
	// AllowUnsafeHost bypasses the production-looking DSN guard when explicitly needed.
	AllowUnsafeHost bool
	// Schemas restricts capture to specific schemas (defaults to all non-system schemas).
	Schemas []string
}

const defaultCaveat = "Does not capture external API calls (e.g., Stripe, email), sequence advances, rolled-back writes, DDL changes, or writes made while triggers are disabled."
