package runner

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"net"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// SleepFunc sleeps for d or returns early if ctx is cancelled.
type SleepFunc func(ctx context.Context, d time.Duration) error

func defaultSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// DefaultRetryableStatusCodes matches the OCS v0.1 retry specification.
var DefaultRetryableStatusCodes = []int{408, 429, 500, 502, 503, 504}

// fullJitterBackoff returns a cryptographically random duration in [0, min(maxBackoff, baseBackoff * 2^attempt)].
func fullJitterBackoff(attempt int, base, maxDur time.Duration) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	capDur := base
	for i := 0; i < attempt; i++ {
		if capDur >= maxDur/2 {
			capDur = maxDur
			break
		}
		capDur *= 2
	}
	if capDur <= 0 || capDur > maxDur {
		capDur = maxDur
	}
	if capDur <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(capDur)+1))
	if err != nil {
		return capDur
	}
	return time.Duration(n.Int64())
}

// isRetryableError returns true strictly for transport/network timeouts,
// PostgreSQL serialization/deadlock errors (40001/40P01), or explicit retryable errors.
func isRetryableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrDriftDetected) ||
		errors.Is(err, ErrSSRFBlocked) ||
		errors.Is(err, ErrSecretNotFound) ||
		errors.Is(err, ErrUnsupportedDriver) ||
		errors.Is(err, ErrNonRetryable) ||
		errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "40001" || pgErr.Code == "40P01"
	}
	var statusErr *retryableStatusError
	return errors.As(err, &statusErr)
}

type retryableStatusError struct {
	code int
	msg  string
}

func (e *retryableStatusError) Error() string {
	return e.msg
}
