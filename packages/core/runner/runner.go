package runner

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

var (
	// ErrDriftDetected signals a strict_cas mismatch during compensation (never retry, route to DLQ).
	ErrDriftDetected = errors.New("runner: drift detected during compensation")
	// ErrSSRFBlocked signals an outbound HTTP attempt to a blocked private/loopback/link-local target.
	ErrSSRFBlocked = errors.New("runner: outbound target blocked by SSRF guard")
	// ErrSecretNotFound signals a missing or invalid secret:// reference.
	ErrSecretNotFound = errors.New("runner: secret not found")
	// ErrUnsupportedDriver signals an unregistered manifest driver.
	ErrUnsupportedDriver = errors.New("runner: unsupported driver")
	// ErrNonRetryable wraps terminal driver errors (e.g., HTTP 4xx other than 408/429).
	ErrNonRetryable = errors.New("runner: non-retryable error")
	// ErrIndeterminateOutcome signals a post-dispatch error (timeout, EOF, reset)
	// where the remote mutation may or may not have committed.
	ErrIndeterminateOutcome = errors.New("runner: indeterminate outcome")
	// ErrGuardViolation signals that a manifest's spec.reversibilityGuard condition
	// evaluated false before compensation (e.g., credit consumed by a finalized invoice).
	ErrGuardViolation = errors.New("runner: reversibility guard violated")
	// ErrPermissionDenied signals an HTTP 401/403 authorization failure during target execution.
	ErrPermissionDenied = errors.New("runner: permission denied")
)

// IsProvenNonDispatchedError reports whether err proves a mutation was never
// executed by the target (as opposed to an indeterminate post-dispatch outcome).
func IsProvenNonDispatchedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrIndeterminateOutcome) {
		return false
	}
	return errors.Is(err, ErrNonRetryable) ||
		errors.Is(err, ErrSSRFBlocked) ||
		errors.Is(err, ErrSecretNotFound) ||
		errors.Is(err, ErrUnsupportedDriver)
}

// ExecRequest carries the full context required to execute a single OCS operation phase.
type ExecRequest struct {
	Manifest  *ocs.Manifest
	Context   TemplateContext
	Operation *ocs.Operation
}

// ExecResult summarizes a completed preflight, forward, or compensate operation.
type ExecResult struct {
	Extracted       map[string]any `json:"extracted,omitempty"`
	StatusCode      int            `json:"status_code,omitempty"`
	RowsAffected    int64          `json:"rows_affected,omitempty"`
	RedactedSummary map[string]any `json:"redacted_summary,omitempty"`
	RawBody         []byte         `json:"-"`
}

// Driver executes OCS operations for a specific backend (http, postgres).
type Driver interface {
	ExecutePreflight(ctx context.Context, req ExecRequest) (*ExecResult, error)
	ExecuteForward(ctx context.Context, req ExecRequest) (*ExecResult, error)
	ExecuteCompensate(ctx context.Context, req ExecRequest) (*ExecResult, error)
}

// Runner dispatches OCS operations to registered drivers with credential resolution,
// exponential backoff with full jitter, and secret scrubbing on all returned errors.
type Runner struct {
	drivers map[ocs.Driver]Driver
	secrets SecretProvider
	sleepFn SleepFunc
}

// NewRunner constructs a Runner with the provided SecretProvider.
func NewRunner(secrets SecretProvider) *Runner {
	if secrets == nil {
		secrets = EnvSecretProvider{}
	}
	return &Runner{
		drivers: make(map[ocs.Driver]Driver),
		secrets: secrets,
		sleepFn: defaultSleep,
	}
}

// RegisterDriver binds a driver implementation to an OCS driver name.
func (r *Runner) RegisterDriver(name ocs.Driver, d Driver) {
	r.drivers[name] = d
}

// WithSleepFunc overrides the backoff sleep function (useful in deterministic tests).
func (r *Runner) WithSleepFunc(fn SleepFunc) *Runner {
	if fn != nil {
		r.sleepFn = fn
	}
	return r
}

// RunPreflight executes manifest.Spec.Preflight with retries and secret isolation.
func (r *Runner) RunPreflight(ctx context.Context, m *ocs.Manifest, tc TemplateContext) (*ExecResult, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil manifest for preflight", ErrNonRetryable)
	}
	return r.execute(ctx, m, m.Spec.Preflight, tc, "preflight")
}

// RunForward executes manifest.Spec.Forward with retries and secret isolation.
func (r *Runner) RunForward(ctx context.Context, m *ocs.Manifest, tc TemplateContext) (*ExecResult, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil manifest for forward", ErrNonRetryable)
	}
	return r.execute(ctx, m, m.Spec.Forward, tc, "forward")
}

// RunCompensate executes manifest.Spec.Compensate with retries, drift checks, and secret isolation.
func (r *Runner) RunCompensate(ctx context.Context, m *ocs.Manifest, tc TemplateContext) (*ExecResult, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil manifest for compensate", ErrNonRetryable)
	}
	return r.execute(ctx, m, m.Spec.Compensate, tc, "compensate")
}

func (r *Runner) execute(ctx context.Context, m *ocs.Manifest, op *ocs.Operation, tc TemplateContext, phase string) (*ExecResult, error) {
	if m == nil || op == nil {
		return nil, fmt.Errorf("%w: nil manifest or %s operation", ErrNonRetryable, phase)
	}
	driver, ok := r.drivers[m.Spec.Driver]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedDriver, m.Spec.Driver)
	}

	var secretVal string
	if m.Spec.CredentialRef != "" {
		resolved, err := r.secrets.Resolve(ctx, m.Spec.CredentialRef)
		if err != nil {
			return nil, err
		}
		secretVal = resolved
	}
	tc.Secret = SecretData{Value: secretVal}

	maxAttempts := 1
	baseBackoff := 100 * time.Millisecond
	maxBackoff := 2 * time.Second
	if rp := m.Spec.RetryPolicy; rp != nil {
		if rp.MaxAttempts >= 1 {
			maxAttempts = rp.MaxAttempts
		}
		if rp.BaseBackoffMs > 0 {
			baseBackoff = time.Duration(rp.BaseBackoffMs) * time.Millisecond
		}
		if rp.MaxBackoffMs > 0 {
			maxBackoff = time.Duration(rp.MaxBackoffMs) * time.Millisecond
		}
	}

	req := ExecRequest{
		Manifest:  m,
		Context:   tc,
		Operation: op,
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			backoff := fullJitterBackoff(attempt-1, baseBackoff, maxBackoff)
			if err := r.sleepFn(ctx, backoff); err != nil {
				if lastErr != nil {
					return nil, scrubErr(lastErr, secretVal)
				}
				return nil, scrubErr(err, secretVal)
			}
		}

		var res *ExecResult
		switch phase {
		case "preflight":
			res, lastErr = driver.ExecutePreflight(ctx, req)
		case "forward":
			res, lastErr = driver.ExecuteForward(ctx, req)
		case "compensate":
			res, lastErr = driver.ExecuteCompensate(ctx, req)
		}
		if lastErr == nil {
			return res, nil
		}
		if !isRetryableError(lastErr) {
			return nil, scrubErr(lastErr, secretVal)
		}
	}
	return nil, scrubErr(lastErr, secretVal)
}

func scrubErr(err error, secretVal string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if secretVal != "" {
		msg = strings.ReplaceAll(msg, secretVal, "[REDACTED]")
		if escaped := url.QueryEscape(secretVal); escaped != "" && escaped != secretVal {
			msg = strings.ReplaceAll(msg, escaped, "[REDACTED]")
		}
		if pathEscaped := url.PathEscape(secretVal); pathEscaped != "" && pathEscaped != secretVal {
			msg = strings.ReplaceAll(msg, pathEscaped, "[REDACTED]")
		}
	}
	msg = string(audit.ScrubSecrets([]byte(msg)))
	// Preserve all matching sentinel errors for errors.Is checks while guaranteeing scrubbed text.
	var matched []error
	for _, s := range []error{ErrPermissionDenied, ErrDriftDetected, ErrGuardViolation, ErrSSRFBlocked, ErrSecretNotFound, ErrUnsupportedDriver, ErrNonRetryable, ErrIndeterminateOutcome} {
		if errors.Is(err, s) {
			matched = append(matched, s)
		}
	}
	if len(matched) > 0 {
		return fmt.Errorf("%w: %s", errors.Join(matched...), msg)
	}
	return errors.New(msg)
}
