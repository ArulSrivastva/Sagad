package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

const maxHTTPResponseBytes = 4 << 20 // 4 MiB cap.

var blockedCIDRs = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),    // IPv4 loopback
	netip.MustParsePrefix("::1/128"),        // IPv6 loopback
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("169.254.0.0/16"), // IPv4 link-local / cloud metadata
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT
	netip.MustParsePrefix("224.0.0.0/4"),    // IPv4 multicast
	netip.MustParsePrefix("ff00::/8"),       // IPv6 multicast
	netip.MustParsePrefix("0.0.0.0/32"),     // Unspecified IPv4
	netip.MustParsePrefix("::/128"),         // Unspecified IPv6
}

// HTTPDriverConfig configures the SSRF-hardened HTTP driver.
type HTTPDriverConfig struct {
	// AllowPrivateNetwork must remain false in production. Set true ONLY for
	// local development, httptest servers, or Docker Compose mock targets.
	AllowPrivateNetwork bool
}

// HTTPDriver executes declarative OCS HTTP operations with SSRF dialer protection.
type HTTPDriver struct {
	cfg    HTTPDriverConfig
	client *http.Client
}

// NewHTTPDriver builds an HTTPDriver whose net.Dialer.Control hook blocks private,
// loopback, link-local, CGNAT, multicast, and IPv4-mapped IPv6 addresses by default.
func NewHTTPDriver(cfg HTTPDriverConfig) *HTTPDriver {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !cfg.AllowPrivateNetwork {
		dialer.Control = ssrfDialControl
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		MaxIdleConns:          32,
	}
	return &HTTPDriver{
		cfg:    cfg,
		client: &http.Client{Transport: transport},
	}
}

func ssrfDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: invalid address %q", ErrSSRFBlocked, address)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: unparseable IP %q", ErrSSRFBlocked, host)
	}
	// Unmap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1, ::ffff:169.254.169.254)
	// BEFORE checking blocked IPv4 CIDR ranges.
	addr = addr.Unmap()
	for _, prefix := range blockedCIDRs {
		if prefix.Contains(addr) {
			return fmt.Errorf("%w: destination %s matches blocked range %s", ErrSSRFBlocked, addr, prefix)
		}
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("%w: destination %s is non-routable", ErrSSRFBlocked, addr)
	}
	return nil
}

// ExecutePreflight runs the read-only preflight HTTP operation.
func (d *HTTPDriver) ExecutePreflight(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	return d.do(ctx, req.Manifest, req.Operation, req.Context)
}

// ExecuteForward runs the forward mutating HTTP operation.
func (d *HTTPDriver) ExecuteForward(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	return d.do(ctx, req.Manifest, req.Operation, req.Context)
}

// ExecuteCompensate checks strict_cas drift via preflight before dispatching compensate.
func (d *HTTPDriver) ExecuteCompensate(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	if req.Manifest.Spec.DriftCheck != nil && req.Manifest.Spec.DriftCheck.Mode == "strict_cas" {
		if req.Manifest.Spec.Preflight == nil {
			return nil, fmt.Errorf("%w: strict_cas requires spec.preflight on http driver", ErrDriftDetected)
		}
		curr, err := d.do(ctx, req.Manifest, req.Manifest.Spec.Preflight, req.Context)
		if err != nil {
			if errors.Is(err, ErrNonRetryable) {
				return nil, fmt.Errorf("%w: preflight lookup failed: %v", ErrDriftDetected, err)
			}
			return nil, err
		}
		ok, err := evalDriftExpression(req.Manifest.Spec.DriftCheck.Expression, curr.Extracted, req.Context.Preflight, req.Context.Forward)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrDriftDetected, err)
		}
		if !ok {
			return nil, fmt.Errorf("%w: expression %q evaluated false", ErrDriftDetected, req.Manifest.Spec.DriftCheck.Expression)
		}
	}
	return d.do(ctx, req.Manifest, req.Operation, req.Context)
}

func (d *HTTPDriver) do(ctx context.Context, m *ocs.Manifest, op *ocs.Operation, tc TemplateContext) (*ExecResult, error) {
	renderedURL, err := RenderTemplate(op.URL, tc)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNonRetryable, err)
	}
	if !strings.HasPrefix(renderedURL, "https://") && !strings.HasPrefix(renderedURL, "http://") {
		return nil, fmt.Errorf("%w: unsupported URL scheme in %q", ErrSSRFBlocked, renderedURL)
	}

	var bodyReader io.Reader
	if op.BodyTemplate != "" {
		renderedBody, err := RenderTemplate(op.BodyTemplate, tc)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNonRetryable, err)
		}
		bodyReader = strings.NewReader(renderedBody)
	}

	callCtx := ctx
	if op.TimeoutMs > 0 {
		var cancel context.CancelFunc
		callCtx, cancel = context.WithTimeout(ctx, time.Duration(op.TimeoutMs)*time.Millisecond)
		defer cancel()
	}

	httpReq, err := http.NewRequestWithContext(callCtx, op.Method, renderedURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNonRetryable, err)
	}
	for k, v := range op.Headers {
		renderedVal, err := RenderTemplate(v, tc)
		if err != nil {
			return nil, fmt.Errorf("%w: header %s: %v", ErrNonRetryable, k, err)
		}
		httpReq.Header.Set(k, renderedVal)
	}

	resp, err := d.client.Do(httpReq)
	if err != nil {
		// Pre-connect DNS lookup or SSRF errors prove the request never reached the target.
		var dnsErr *net.DNSError
		if errors.Is(err, ErrSSRFBlocked) || errors.As(err, &dnsErr) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrIndeterminateOutcome, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read response: %w", ErrIndeterminateOutcome, err)
	}
	if len(respBody) > maxHTTPResponseBytes {
		return nil, fmt.Errorf("%w: response exceeded %d byte limit", ErrNonRetryable, maxHTTPResponseBytes)
	}

	if resp.StatusCode >= 400 {
		if isRetryableHTTPStatus(m, resp.StatusCode) {
			return nil, &retryableStatusError{
				code: resp.StatusCode,
				msg:  fmt.Sprintf("http %d from %s %s", resp.StatusCode, op.Method, renderedURL),
			}
		}
		return nil, fmt.Errorf("%w: http %d from %s %s", ErrNonRetryable, resp.StatusCode, op.Method, renderedURL)
	}

	extracted := make(map[string]any)
	if len(op.Extract) > 0 && len(respBody) > 0 {
		var parsed map[string]any
		if err := json.Unmarshal(respBody, &parsed); err == nil {
			for outKey, jsonPath := range op.Extract {
				if val, extractErr := ExtractDotPath(parsed, jsonPath); extractErr == nil {
					extracted[outKey] = val
				}
			}
		}
	}

	return &ExecResult{
		Extracted:  extracted,
		StatusCode: resp.StatusCode,
		RedactedSummary: map[string]any{
			"method":      op.Method,
			"status_code": resp.StatusCode,
		},
	}, nil
}

func isRetryableHTTPStatus(m *ocs.Manifest, code int) bool {
	codes := DefaultRetryableStatusCodes
	if m.Spec.RetryPolicy != nil && len(m.Spec.RetryPolicy.RetryableStatusCodes) > 0 {
		codes = m.Spec.RetryPolicy.RetryableStatusCodes
	}
	for _, c := range codes {
		if c == code {
			return true
		}
	}
	return false
}

// evalDriftExpression safely evaluates simple "lhs == rhs" or "lhs != rhs" expressions
// without arbitrary eval. Field lookups resolve against current preflight, forward, or preflight maps.
func evalDriftExpression(expr string, current, preflight, forward map[string]any) (bool, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return true, nil
	}
	var op string
	var parts []string
	switch {
	case strings.Contains(trimmed, "=="):
		op = "=="
		parts = strings.SplitN(trimmed, "==", 2)
	case strings.Contains(trimmed, "!="):
		op = "!="
		parts = strings.SplitN(trimmed, "!=", 2)
	default:
		return false, fmt.Errorf("unsupported drift expression %q (expected == or !=)", expr)
	}
	lhs, err := resolveDriftOperand(strings.TrimSpace(parts[0]), current, preflight, forward)
	if err != nil {
		return false, err
	}
	rhs, err := resolveDriftOperand(strings.TrimSpace(parts[1]), current, preflight, forward)
	if err != nil {
		return false, err
	}
	lb, _ := json.Marshal(lhs)
	rb, _ := json.Marshal(rhs)
	equal := string(lb) == string(rb)
	if op == "==" {
		return equal, nil
	}
	return !equal, nil
}

func resolveDriftOperand(token string, current, preflight, forward map[string]any) (any, error) {
	switch {
	case strings.HasPrefix(token, "current."):
		return ExtractDotPath(current, token[len("current."):])
	case strings.HasPrefix(token, "forward."):
		return ExtractDotPath(forward, token[len("forward."):])
	case strings.HasPrefix(token, "preflight."):
		return ExtractDotPath(preflight, token[len("preflight."):])
	default:
		if v, err := ExtractDotPath(current, token); err == nil {
			return v, nil
		}
		return ExtractDotPath(forward, token)
	}
}
