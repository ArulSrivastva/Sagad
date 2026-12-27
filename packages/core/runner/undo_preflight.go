package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

// ErrUndoPreflightFailed indicates a pre-act undo capability or permission probe failed closed.
var ErrUndoPreflightFailed = errors.New("runner: undo_preflight check failed")

// RunUndoPreflight executes m.Spec.UndoPreflight before a forward write and
// validates response status, permissions, and declarative state assertions.
func (r *Runner) RunUndoPreflight(ctx context.Context, m *ocs.Manifest, tc TemplateContext) error {
	if m == nil || m.Spec.UndoPreflight == nil {
		return nil
	}
	up := m.Spec.UndoPreflight
	drvName := ocs.Driver(up.Driver)
	if drvName == "" {
		drvName = m.Spec.Driver
	}
	driver, ok := r.drivers[drvName]
	if !ok {
		return fmt.Errorf("%w: unregistered driver %q", ErrUndoPreflightFailed, drvName)
	}

	var secretVal string
	if m.Spec.CredentialRef != "" {
		resolved, err := r.secrets.Resolve(ctx, m.Spec.CredentialRef)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUndoPreflightFailed, err)
		}
		secretVal = resolved
	}
	tc.Secret = SecretData{Value: secretVal}

	timeoutMs := 5000
	if up.TimeoutMs > 0 {
		timeoutMs = up.TimeoutMs
	} else if up.Timeout != "" {
		if d, err := time.ParseDuration(up.Timeout); err == nil && d > 0 {
			timeoutMs = int(d.Milliseconds())
			if timeoutMs < 1 {
				timeoutMs = 1
			}
		} else {
			return fmt.Errorf("%w: invalid timeout %q", ErrUndoPreflightFailed, up.Timeout)
		}
	}

	toolName := strings.TrimSpace(up.ToolName)
	if toolName == "" {
		toolName = strings.TrimSpace(up.Tool)
	}
	argsTmpl := strings.TrimSpace(up.ArgumentsTemplate)
	if argsTmpl == "" && len(up.Arguments) > 0 {
		if b, err := json.Marshal(up.Arguments); err == nil {
			argsTmpl = string(b)
		}
	}

	op := &ocs.Operation{
		TimeoutMs:         timeoutMs,
		Method:            up.Method,
		URL:               up.URL,
		Headers:           up.Headers,
		BodyTemplate:      up.BodyTemplate,
		ServerURL:         up.ServerURL,
		ToolName:          toolName,
		ArgumentsTemplate: argsTmpl,
	}

	preCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	// Build a temporary manifest copy carrying UndoPreflight's driver/retry settings
	// (single attempt fail-closed check unless retryPolicy exists).
	probeManifest := *m
	probeManifest.Spec.Driver = drvName
	res, err := driver.ExecutePreflight(preCtx, ExecRequest{
		Manifest:  &probeManifest,
		Context:   tc,
		Operation: op,
	})
	if err != nil {
		clean := scrubErr(err, secretVal)
		return fmt.Errorf("%w: %s", ErrUndoPreflightFailed, clean.Error())
	}
	if len(up.ExpectedStatus) > 0 {
		matched := false
		for _, want := range up.ExpectedStatus {
			if res.StatusCode == want {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%w: unexpected status HTTP %d (expected %v)", ErrUndoPreflightFailed, res.StatusCode, up.ExpectedStatus)
		}
	}
	if len(up.Assertions) > 0 {
		var parsed any
		if len(bytes.TrimSpace(res.RawBody)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(res.RawBody))
			dec.UseNumber()
			if err := dec.Decode(&parsed); err != nil {
				return fmt.Errorf("%w: malformed JSON response during assertion check", ErrUndoPreflightFailed)
			}
			var trailing any
			if err2 := dec.Decode(&trailing); err2 != io.EOF {
				return fmt.Errorf("%w: trailing garbage after JSON during assertion check", ErrUndoPreflightFailed)
			}
		} else if len(res.Extracted) > 0 {
			parsed = res.Extracted
		} else {
			return fmt.Errorf("%w: empty response body during assertion check (fail-closed)", ErrUndoPreflightFailed)
		}
		ok, detail, evalErr := ocs.EvaluatePredicates(parsed, up.Assertions)
		if evalErr != nil {
			return fmt.Errorf("%w: assertion error: %v", ErrUndoPreflightFailed, evalErr)
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrUndoPreflightFailed, detail)
		}
	}
	return nil
}
