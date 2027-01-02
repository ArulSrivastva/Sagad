package main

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
	"net/url"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
)

const (
	notifySecretEnv   = "SAGAD_NOTIFY_WEBHOOK_SECRET" //nolint:gosec // G101: env var name, not a secret
	notifyAttempts    = 3
	notifyTimeout     = 5 * time.Second
	notifyMaxFailures = 50
	notifyMaxDetail   = 500 // runes
)

var errNotifyBlocked = errors.New("destination blocked by SSRF guard")

// notifyBlocked lists ranges that the netip.Addr predicates do not cover.
var notifyBlocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can embed a private IPv4
}

type notifyPayload struct {
	Event           string          `json:"event"`
	Date            string          `json:"date"`
	GeneratedAt     string          `json:"generated_at"`
	Reports         int             `json:"reports"`
	Passed          int             `json:"passed"`
	Failed          int             `json:"failed"`
	Skipped         int             `json:"skipped"`
	Unverified      int             `json:"unverified"`
	Effects         reportEffects   `json:"effects"`
	Failures        []reportFailure `json:"failures"`
	FailuresOmitted int             `json:"failures_omitted,omitempty"`
}

type notifier struct {
	url          string
	secret       []byte
	allowPrivate bool
	backoff      time.Duration
}

func newNotifier(rawURL string, allowPrivate bool) (*notifier, error) {
	u, err := url.Parse(rawURL)
	// The URL is never echoed: webhook paths and queries often carry tokens.
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("invalid --notify-webhook: want an http(s) URL with a host and no user info")
	}
	return &notifier{
		url:          rawURL,
		secret:       []byte(os.Getenv(notifySecretEnv)),
		allowPrivate: allowPrivate,
		backoff:      500 * time.Millisecond,
	}, nil
}

// notifyDialControl runs on the resolved IP right before connecting, so a DNS
// name cannot pass a check and then resolve to an internal address.
func notifyDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errNotifyBlocked
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return errNotifyBlocked
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return errNotifyBlocked
	}
	for _, p := range notifyBlocked {
		if p.Contains(addr) {
			return errNotifyBlocked
		}
	}
	return nil
}

func buildNotifyPayload(s *reportSummary, secret string) notifyPayload {
	scrub := func(v string) string { return redact.Scrub(v, secret) }
	p := notifyPayload{
		Event: "sagad.report.failure", Date: s.Date, GeneratedAt: s.GeneratedAt,
		Reports: s.Reports, Passed: s.Passed, Failed: s.Failed,
		Skipped: s.Skipped, Unverified: s.Unverified, Effects: s.Effects,
		Failures: []reportFailure{},
	}
	for _, f := range s.Failures {
		if len(p.Failures) == notifyMaxFailures {
			p.FailuresOmitted = len(s.Failures) - notifyMaxFailures
			break
		}
		// Scrub before truncating, so a cut can never split a secret.
		detail := []rune(scrub(f.Detail))
		if len(detail) > notifyMaxDetail {
			detail = detail[:notifyMaxDetail]
		}
		p.Failures = append(p.Failures, reportFailure{
			Source: scrub(f.Source), Target: scrub(f.Target), Phase: scrub(f.Phase),
			Status: f.Status, EffectClass: f.EffectClass, Detail: string(detail),
		})
	}
	return p
}

// send delivers the payload, retrying network errors, 429 and 5xx responses.
func (n *notifier) send(ctx context.Context, summary *reportSummary) error {
	body, err := json.Marshal(buildNotifyPayload(summary, string(n.secret)))
	if err != nil {
		return fmt.Errorf("encode webhook payload: %w", err)
	}

	control := notifyDialControl
	if n.allowPrivate {
		control = runner.LinkLocalDialControl // still blocks cloud metadata
	}
	dialer := &net.Dialer{Timeout: notifyTimeout, Control: control}
	// No Proxy: through a proxy the guard would only see the proxy's address.
	transport := &http.Transport{DialContext: dialer.DialContext}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   notifyTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	wait := n.backoff
	for attempt := 1; ; attempt++ {
		retry, err := n.post(ctx, client, body)
		if err == nil {
			return nil
		}
		if !retry || attempt == notifyAttempts {
			return fmt.Errorf("notify webhook failed after %d attempt(s): %w", attempt, err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("notify webhook: %w", ctx.Err())
		case <-time.After(wait):
			wait *= 2
		}
	}
}

func (n *notifier) post(ctx context.Context, client *http.Client, body []byte) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return false, errors.New("could not build request")
	}
	req.Header.Set("Content-Type", "application/json")
	if len(n.secret) > 0 {
		ts := time.Now().Unix()
		req.Header.Set(gate.HeaderTimestamp, strconv.FormatInt(ts, 10))
		req.Header.Set(gate.HeaderSignature, gate.SignPayload(n.secret, ts, body))
	}

	resp, err := client.Do(req) //nolint:gosec // G704: destination is checked at dial time
	if err != nil {
		// url.Error repeats the full URL, so report only its cause.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		if errors.Is(err, errNotifyBlocked) || errors.Is(err, runner.ErrSSRFBlocked) {
			return false, err
		}
		return true, errors.New(redact.Scrub(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false, nil
	}
	retry = resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
	return retry, fmt.Errorf("HTTP %d", resp.StatusCode)
}
