package runner

import (
	"bytes"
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

// LinkLocalDialControl is a net.Dialer.Control hook that blocks link-local
// (including cloud metadata), multicast and unspecified addresses while still
// allowing loopback and private sandbox targets.
func LinkLocalDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: invalid address %q", ErrSSRFBlocked, address)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: unparseable IP %q", ErrSSRFBlocked, host)
	}
	addr = addr.Unmap()
	if addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("%w: destination %s is not allowed", ErrSSRFBlocked, addr)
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

// ExecuteCompensate checks reversibilityGuard and strict_cas drift before dispatching compensate.
// For Stripe customer balance transactions, it performs a real paginated list
// lookup (GET .../balance_transactions?limit=100&starting_after=...) and verifies
// the original transaction exists and has not already been reversed, allowing
// unrelated background balance traffic.
func (d *HTTPDriver) ExecuteCompensate(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	stripeList := req.Manifest.Spec.DriftCheck != nil &&
		req.Manifest.Spec.DriftCheck.Mode == "strict_cas" &&
		isStripeBalanceTxnOp(req.Operation)
	needPreflight := req.Manifest.Spec.ReversibilityGuard != nil ||
		(req.Manifest.Spec.DriftCheck != nil && req.Manifest.Spec.DriftCheck.Mode == "strict_cas" && !stripeList)
	var curr *ExecResult
	if needPreflight {
		if req.Manifest.Spec.Preflight == nil {
			return nil, fmt.Errorf("%w: preflight required on http driver for driftCheck/reversibilityGuard", ErrDriftDetected)
		}
		var err error
		curr, err = d.do(ctx, req.Manifest, req.Manifest.Spec.Preflight, req.Context)
		if err != nil {
			if errors.Is(err, ErrNonRetryable) {
				return nil, fmt.Errorf("%w: preflight lookup failed: %v", ErrDriftDetected, err)
			}
			return nil, err
		}
	}
	if g := req.Manifest.Spec.ReversibilityGuard; g != nil {
		ok, err := EvalConditionExpression(g.Condition, curr.Extracted, req.Context.Preflight, req.Context.Forward, req.Context.Input)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrGuardViolation, err)
		}
		if !ok {
			reason := g.Reason
			if reason == "" {
				reason = fmt.Sprintf("condition %q evaluated false", g.Condition)
			}
			return nil, fmt.Errorf("%w: %s", ErrGuardViolation, reason)
		}
	}
	if stripeList {
		if err := d.verifyStripeBalanceTxnNotReversed(ctx, req); err != nil {
			return nil, err
		}
		return d.do(ctx, req.Manifest, req.Operation, req.Context)
	}
	if req.Manifest.Spec.DriftCheck != nil && req.Manifest.Spec.DriftCheck.Mode == "strict_cas" {
		ok, err := EvalConditionExpression(req.Manifest.Spec.DriftCheck.Expression, curr.Extracted, req.Context.Preflight, req.Context.Forward, req.Context.Input)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrDriftDetected, err)
		}
		if !ok {
			return nil, fmt.Errorf("%w: expression %q evaluated false", ErrDriftDetected, req.Manifest.Spec.DriftCheck.Expression)
		}
	}
	return d.do(ctx, req.Manifest, req.Operation, req.Context)
}

func isStripeBalanceTxnOp(op *ocs.Operation) bool {
	return op != nil && strings.Contains(op.URL, "/balance_transactions") && strings.Contains(op.BodyTemplate, "original_balance_txn_id")
}

// ReconcileStripeBalanceTxn paginates GET .../balance_transactions?limit=100 to
// locate a forward transaction by metadata.sagad_forward_key (never using fake
// query parameters). Returns (txn, found, err).
func (d *HTTPDriver) ReconcileStripeBalanceTxn(ctx context.Context, listURL string, headers map[string]string, fwdKey string) (map[string]any, bool, error) {
	txns, err := d.listStripeBalanceTxns(ctx, listURL, headers, 10)
	if err != nil {
		return nil, false, err
	}
	for _, txn := range txns {
		if meta, ok := txn["metadata"].(map[string]any); ok {
			if fmt.Sprint(meta["sagad_forward_key"]) == fwdKey {
				return txn, true, nil
			}
		}
	}
	return nil, false, nil
}

func (d *HTTPDriver) verifyStripeBalanceTxnNotReversed(ctx context.Context, req ExecRequest) error {
	renderedURL, err := RenderTemplate(req.Operation.URL, req.Context)
	if err != nil {
		return fmt.Errorf("%w: render stripe list url: %v", ErrDriftDetected, err)
	}
	headers := make(map[string]string, len(req.Operation.Headers))
	for k, v := range req.Operation.Headers {
		if strings.EqualFold(k, "Idempotency-Key") || strings.EqualFold(k, "Content-Type") {
			continue
		}
		if rv, rErr := RenderTemplate(v, req.Context); rErr == nil {
			headers[k] = rv
		}
	}
	txns, err := d.listStripeBalanceTxns(ctx, renderedURL, headers, 10)
	if err != nil {
		return err
	}
	origID := fmt.Sprint(req.Context.Forward["balance_txn_id"])
	if origID == "<nil>" {
		origID = ""
	}
	fwdKey := req.Context.Tx.ForwardIdempotencyKey
	cmpKey := req.Context.Tx.CompensateIdempotencyKey

	foundOrig := false
	for _, txn := range txns {
		id := fmt.Sprint(txn["id"])
		meta, _ := txn["metadata"].(map[string]any)
		if (origID != "" && id == origID) || (fwdKey != "" && fmt.Sprint(meta["sagad_forward_key"]) == fwdKey) {
			foundOrig = true
			if origID == "" {
				origID = id
			}
		}
		if cmpKey != "" && fmt.Sprint(meta["sagad_compensate_key"]) == cmpKey {
			return fmt.Errorf("%w: balance transaction %s already reversed by %s", ErrDriftDetected, origID, cmpKey)
		}
		if origID != "" && fmt.Sprint(meta["original_balance_txn_id"]) == origID {
			return fmt.Errorf("%w: balance transaction %s already has reversal %s", ErrDriftDetected, origID, id)
		}
	}
	if !foundOrig {
		return fmt.Errorf("%w: original balance transaction %q not found", ErrDriftDetected, origID)
	}
	return nil
}

func (d *HTTPDriver) listStripeBalanceTxns(ctx context.Context, baseURL string, headers map[string]string, maxPages int) ([]map[string]any, error) {
	if maxPages <= 0 {
		maxPages = 10
	}
	var all []map[string]any
	startingAfter := ""
	for page := 0; page < maxPages; page++ {
		pageURL := baseURL + "?limit=100"
		if startingAfter != "" {
			pageURL += "&starting_after=" + startingAfter
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNonRetryable, err)
		}
		for k, v := range headers {
			httpReq.Header.Set(k, v)
		}
		resp, err := d.client.Do(httpReq)
		if err != nil {
			var dnsErr *net.DNSError
			if errors.Is(err, ErrSSRFBlocked) || errors.As(err, &dnsErr) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %w", ErrIndeterminateOutcome, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("%w: read stripe list: %w", ErrIndeterminateOutcome, readErr)
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return nil, fmt.Errorf("%w: %w: http %d from GET %s", ErrPermissionDenied, ErrNonRetryable, resp.StatusCode, pageURL)
		}
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("%w: http %d from GET %s", ErrNonRetryable, resp.StatusCode, pageURL)
		}
		var envelope struct {
			Object  string           `json:"object"`
			Data    []map[string]any `json:"data"`
			HasMore bool             `json:"has_more"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			return nil, fmt.Errorf("%w: decode stripe list: %v", ErrDriftDetected, err)
		}
		all = append(all, envelope.Data...)
		if !envelope.HasMore || len(envelope.Data) == 0 {
			break
		}
		lastID := fmt.Sprint(envelope.Data[len(envelope.Data)-1]["id"])
		if lastID == "" || lastID == "<nil>" || lastID == startingAfter {
			break
		}
		startingAfter = lastID
	}
	return all, nil
}

func isExplicitDefiniteRejection(op *ocs.Operation, code int) bool {
	if code < 400 || code >= 500 || code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code == 524 {
		return false
	}
	if op != nil && len(op.DefiniteRejectionStatuses) > 0 {
		for _, allowed := range op.DefiniteRejectionStatuses {
			if allowed == code {
				return true
			}
		}
		return false
	}
	// Safe pre-commit client rejections with readable body.
	switch code {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusUnprocessableEntity:
		return true
	default:
		return false
	}
}

func (d *HTTPDriver) do(ctx context.Context, m *ocs.Manifest, op *ocs.Operation, tc TemplateContext) (*ExecResult, error) {
	renderedURL, err := RenderTemplate(op.URL, tc)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %v", ErrPreDispatch, ErrNonRetryable, err)
	}
	if !strings.HasPrefix(renderedURL, "https://") && !strings.HasPrefix(renderedURL, "http://") {
		return nil, fmt.Errorf("%w: unsupported URL scheme in %q", ErrSSRFBlocked, renderedURL)
	}

	var bodyReader io.Reader
	if op.BodyTemplate != "" {
		renderedBody, err := RenderTemplate(op.BodyTemplate, tc)
		if err != nil {
			return nil, fmt.Errorf("%w: %w: %v", ErrPreDispatch, ErrNonRetryable, err)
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
		return nil, fmt.Errorf("%w: %w: %v", ErrPreDispatch, ErrNonRetryable, err)
	}
	for k, v := range op.Headers {
		renderedVal, err := RenderTemplate(v, tc)
		if err != nil {
			return nil, fmt.Errorf("%w: %w: header %s: %v", ErrPreDispatch, ErrNonRetryable, k, err)
		}
		httpReq.Header.Set(k, renderedVal)
	}
	if dc := m.Spec.DriftCheck; dc != nil && dc.ETagPath != "" && dc.IfMatchHeader != "" && op != m.Spec.Preflight {
		if etag, err := ExtractDotPath(tc.Preflight, dc.ETagPath); err == nil && etag != nil {
			if s := fmt.Sprint(etag); s != "" {
				httpReq.Header.Set(dc.IfMatchHeader, s)
			}
		}
	}

	resp, err := d.client.Do(httpReq)
	if err != nil {
		// Pre-connect DNS lookup or SSRF errors prove the request never reached the target.
		var dnsErr *net.DNSError
		if errors.Is(err, ErrSSRFBlocked) {
			return nil, err
		}
		if errors.As(err, &dnsErr) {
			return nil, fmt.Errorf("%w: %w", ErrPreDispatch, err)
		}
		return nil, fmt.Errorf("%w: %w", ErrIndeterminateOutcome, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read response: %w", ErrIndeterminateOutcome, err)
	}
	if len(respBody) > maxHTTPResponseBytes {
		return nil, fmt.Errorf("%w: %w: %w (%d byte limit)", ErrBodyTooLarge, ErrIndeterminateOutcome, ErrNonRetryable, maxHTTPResponseBytes)
	}

	if resp.StatusCode == http.StatusPreconditionFailed {
		return nil, fmt.Errorf("%w: http 412 precondition failed from %s %s", ErrDriftDetected, op.Method, renderedURL)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		if isExplicitDefiniteRejection(op, resp.StatusCode) {
			return nil, fmt.Errorf("%w: %w: %w: http %d from %s %s", ErrPermissionDenied, ErrDefiniteRejection, ErrNonRetryable, resp.StatusCode, op.Method, renderedURL)
		}
		return nil, fmt.Errorf("%w: %w: %w: http %d from %s %s", ErrPermissionDenied, ErrIndeterminateOutcome, ErrNonRetryable, resp.StatusCode, op.Method, renderedURL)
	}
	if resp.StatusCode >= 400 {
		if isRetryableHTTPStatus(m, resp.StatusCode) {
			return nil, &retryableStatusError{
				code: resp.StatusCode,
				msg:  fmt.Sprintf("http %d from %s %s", resp.StatusCode, op.Method, renderedURL),
			}
		}
		if isExplicitDefiniteRejection(op, resp.StatusCode) {
			return nil, fmt.Errorf("%w: %w: http %d from %s %s", ErrDefiniteRejection, ErrNonRetryable, resp.StatusCode, op.Method, renderedURL)
		}
		return nil, fmt.Errorf("%w: %w: http %d from %s %s", ErrIndeterminateOutcome, ErrNonRetryable, resp.StatusCode, op.Method, renderedURL)
	}

	extracted := make(map[string]any)
	if len(respBody) > 0 {
		var parsed map[string]any
		dec := json.NewDecoder(bytes.NewReader(respBody))
		dec.UseNumber()
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		isJSONResp := strings.Contains(ct, "application/json")
		if err := dec.Decode(&parsed); err != nil {
			if len(op.Extract) > 0 || isJSONResp {
				return nil, fmt.Errorf("%w: %w: invalid json response on http %d: %v", ErrIndeterminateOutcome, ErrNonRetryable, resp.StatusCode, err)
			}
		} else if parsed != nil {
			if len(op.Extract) > 0 {
				for outKey, jsonPath := range op.Extract {
					if val, extractErr := ExtractDotPath(parsed, jsonPath); extractErr == nil {
						extracted[outKey] = val
					}
				}
			} else {
				extracted = parsed
			}
		}
	}

	return &ExecResult{
		Extracted:  extracted,
		StatusCode: resp.StatusCode,
		RawBody:    respBody,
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

// EvalConditionExpression checks equality, inequality or a single ID addition
// without arbitrary eval. Field lookups resolve against current preflight, forward, input, or literal booleans/strings.
func EvalConditionExpression(expr string, current, preflight, forward, input map[string]any) (bool, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return true, nil
	}
	if fields := strings.Fields(trimmed); len(fields) == 3 && fields[1] == "added_id" {
		if !strings.HasPrefix(fields[0], "current.") || !strings.HasPrefix(fields[2], "forward.") {
			return false, errors.New("added_id requires current and forward fields")
		}
		key := strings.TrimPrefix(fields[0], "current.")
		id, _ := forward[strings.TrimPrefix(fields[2], "forward.")].(string)
		return singleIDAdded(preflight[key], current[key], id)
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
		return false, fmt.Errorf("unsupported condition expression %q (expected == or !=)", expr)
	}
	lhs, err := resolveDriftOperand(strings.TrimSpace(parts[0]), current, preflight, forward, input)
	if err != nil {
		if op == "!=" && strings.TrimSpace(parts[1]) == "true" {
			// Absent boolean flag on a "!= true" guard means the condition is not violated.
			return true, nil
		}
		return false, err
	}
	rhs, err := resolveDriftOperand(strings.TrimSpace(parts[1]), current, preflight, forward, input)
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

func resolveDriftOperand(token string, current, preflight, forward, input map[string]any) (any, error) {
	switch token {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, nil
	}
	if len(token) >= 2 && ((token[0] == '"' && token[len(token)-1] == '"') || (token[0] == '\'' && token[len(token)-1] == '\'')) {
		return token[1 : len(token)-1], nil
	}
	switch {
	case strings.HasPrefix(token, "current."):
		return ExtractDotPath(current, token[len("current."):])
	case strings.HasPrefix(token, "forward."):
		return ExtractDotPath(forward, token[len("forward."):])
	case strings.HasPrefix(token, "preflight."):
		return ExtractDotPath(preflight, token[len("preflight."):])
	case strings.HasPrefix(token, "input."):
		return ExtractDotPath(input, token[len("input."):])
	default:
		if v, err := ExtractDotPath(current, token); err == nil {
			return v, nil
		}
		return ExtractDotPath(forward, token)
	}
}

// singleIDAdded requires exactly one new membership. A reordered list is
// equivalent, but a duplicate, missing ID or concurrent change is unsafe.
func singleIDAdded(before, after any, id string) (bool, error) {
	ids := func(value any) (map[string]bool, error) {
		rows, ok := value.([]any)
		if !ok || rows == nil {
			return nil, errors.New("added_id expects a JSON array")
		}
		seen := make(map[string]bool, len(rows))
		for _, row := range rows {
			obj, _ := row.(map[string]any)
			key, _ := obj["id"].(string)
			if key == "" || seen[key] {
				return nil, errors.New("added_id requires unique nonempty string IDs")
			}
			seen[key] = true
		}
		return seen, nil
	}
	original, err := ids(before)
	if err != nil {
		return false, err
	}
	current, err := ids(after)
	if err != nil {
		return false, err
	}
	if original[id] || !current[id] || len(current) != len(original)+1 {
		return false, nil
	}
	for key := range original {
		if !current[key] {
			return false, nil
		}
	}
	return true, nil
}
