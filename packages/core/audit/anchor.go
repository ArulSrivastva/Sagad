package audit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// AnchorCheckpoint is the signed terminal-state proof emitted to off-server anchors
// so a compromised host cannot silently rewrite, truncate, or fork the local ledger.
type AnchorCheckpoint struct {
	RunID       string `json:"run_id"`
	FinalStatus string `json:"final_status"`
	FinalSeq    int    `json:"final_seq"`
	HeadHash    string `json:"head_hash"`
	AnchoredAt  string `json:"anchored_at"`
	Signature   string `json:"signature"`
}

// AuditAnchor writes signed terminal-state checkpoints to an external sink.
type AuditAnchor interface {
	Anchor(ctx context.Context, cp AnchorCheckpoint) error
}

// SignCheckpoint computes the canonical HMAC-SHA256 signature for cp.
func SignCheckpoint(signingKey []byte, cp *AnchorCheckpoint) (string, error) {
	if len(signingKey) < MinSigningKeyBytes {
		return "", ErrInvalidSigningKey
	}
	if cp == nil {
		return "", errors.New("audit: checkpoint must not be nil")
	}
	tuple := cp.RunID + "|" +
		cp.FinalStatus + "|" +
		strconv.Itoa(cp.FinalSeq) + "|" +
		cp.HeadHash + "|" +
		cp.AnchoredAt
	mac := hmac.New(sha256.New, signingKey)
	mac.Write([]byte(tuple))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// BuildCheckpoint constructs and signs an AnchorCheckpoint for a terminal run.
func BuildCheckpoint(signingKey []byte, runID, finalStatus string, finalSeq int, headHash string, at time.Time) (AnchorCheckpoint, error) {
	cp := AnchorCheckpoint{
		RunID:       runID,
		FinalStatus: finalStatus,
		FinalSeq:    finalSeq,
		HeadHash:    headHash,
		AnchoredAt:  at.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
	}
	sig, err := SignCheckpoint(signingKey, &cp)
	if err != nil {
		return AnchorCheckpoint{}, err
	}
	cp.Signature = sig
	return cp, nil
}

// FileAnchor appends signed JSONL checkpoints to a file (intended for a separate mount/volume).
type FileAnchor struct {
	mu   sync.Mutex
	path string
}

// NewFileAnchor constructs a FileAnchor targeting path.
func NewFileAnchor(path string) *FileAnchor {
	return &FileAnchor{path: filepath.Clean(path)}
}

// Anchor appends cp as a single JSONL line inside an os.OpenRoot handle.
func (a *FileAnchor) Anchor(_ context.Context, cp AnchorCheckpoint) error {
	line, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	a.mu.Lock()
	defer a.mu.Unlock()

	dir := filepath.Dir(a.path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("audit: create anchor dir: %w", err)
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("audit: open anchor file: %w", err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("audit: write anchor checkpoint: %w", err)
	}
	return f.Sync()
}

// LoadAnchorCheckpoints reads all checkpoints for runID from a JSONL anchor file.
func LoadAnchorCheckpoints(path, runID string) ([]AnchorCheckpoint, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("audit: open anchor dir: %w", err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(filepath.Base(clean))
	if err != nil {
		return nil, fmt.Errorf("audit: read anchor file: %w", err)
	}
	var out []AnchorCheckpoint
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var cp AnchorCheckpoint
		if err := json.Unmarshal([]byte(trimmed), &cp); err != nil {
			return nil, fmt.Errorf("audit: parse anchor line: %w", err)
		}
		if runID == "" || cp.RunID == runID {
			out = append(out, cp)
		}
	}
	return out, nil
}

// VerifyAgainstAnchor verifies that vr matches the latest off-server checkpoint
// for runID and confirms the checkpoint signature when signingKey is provided.
func VerifyAgainstAnchor(signingKey []byte, vr *VerifyResult, anchor AnchorCheckpoint) error {
	if vr == nil {
		return errors.New("audit: verify result must not be nil")
	}
	if len(signingKey) >= MinSigningKeyBytes {
		expectedSig, err := SignCheckpoint(signingKey, &anchor)
		if err != nil {
			return err
		}
		if !hmac.Equal([]byte(expectedSig), []byte(anchor.Signature)) {
			return fmt.Errorf("audit: anchor checkpoint signature invalid for run %s", anchor.RunID)
		}
	}
	if vr.EventCount < anchor.FinalSeq {
		return fmt.Errorf("audit: ledger truncated for run %s: local seq=%d < anchored seq=%d", vr.RunID, vr.EventCount, anchor.FinalSeq)
	}
	if vr.EventCount == anchor.FinalSeq && !hmac.Equal([]byte(vr.HeadHash), []byte(anchor.HeadHash)) {
		return fmt.Errorf("audit: ledger forked for run %s: local head=%s != anchored head=%s", vr.RunID, vr.HeadHash, anchor.HeadHash)
	}
	if vr.HeadHash != anchor.HeadHash && vr.EventCount == anchor.FinalSeq {
		return fmt.Errorf("audit: ledger head hash mismatch for run %s", vr.RunID)
	}
	return nil
}

var anchorBlockedCIDRs = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("0.0.0.0/32"),
	netip.MustParsePrefix("::/128"),
}

func anchorSSRFControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("audit: invalid anchor address %q", address)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("audit: unparseable anchor IP %q", host)
	}
	addr = addr.Unmap()
	for _, p := range anchorBlockedCIDRs {
		if p.Contains(addr) {
			return fmt.Errorf("audit: anchor destination %s blocked by SSRF guard", addr)
		}
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("audit: anchor destination %s is non-routable", addr)
	}
	return nil
}

// WebhookAnchor POSTs HMAC-signed checkpoints to an SSRF-checked HTTPS endpoint with bounded retries.
type WebhookAnchor struct {
	url        string
	signingKey []byte
	client     *http.Client
	maxRetries int
}

// NewWebhookAnchor constructs a WebhookAnchor. Only https:// URLs are allowed unless allowPrivate is true.
func NewWebhookAnchor(webhookURL string, signingKey []byte, allowPrivate bool) (*WebhookAnchor, error) {
	if !allowPrivate && !strings.HasPrefix(webhookURL, "https://") {
		return nil, fmt.Errorf("audit: anchor webhook must use https://, got %q", webhookURL)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	if !allowPrivate {
		dialer.Control = anchorSSRFControl
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DialContext: dialer.DialContext},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("audit: anchor webhook redirects are rejected")
		},
	}
	cp := make([]byte, len(signingKey))
	copy(cp, signingKey)
	return &WebhookAnchor{url: webhookURL, signingKey: cp, client: client, maxRetries: 3}, nil
}

// Anchor posts cp to the webhook with bounded exponential backoff retries.
func (w *WebhookAnchor) Anchor(ctx context.Context, cp AnchorCheckpoint) error {
	body, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < w.maxRetries; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(time.Duration(50*(1<<(attempt-1))) * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Sagad-Anchor-Signature", "v1="+cp.Signature)
		resp, err := w.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("audit: anchor webhook returned HTTP %d", resp.StatusCode)
	}
	return lastErr
}

// MultiAnchor fans out checkpoints to all configured AuditAnchor sinks.
type MultiAnchor struct {
	anchors []AuditAnchor
}

// NewMultiAnchor returns a composite anchor over non-nil sinks.
func NewMultiAnchor(anchors ...AuditAnchor) *MultiAnchor {
	var valid []AuditAnchor
	for _, a := range anchors {
		if a != nil {
			valid = append(valid, a)
		}
	}
	return &MultiAnchor{anchors: valid}
}

// Anchor invokes every configured sink and joins any errors.
func (m *MultiAnchor) Anchor(ctx context.Context, cp AnchorCheckpoint) error {
	var errs []error
	for _, a := range m.anchors {
		if err := a.Anchor(ctx, cp); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
