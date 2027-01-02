package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

const (
	// HeaderWebhookID identifies one event. It stays the same when a delivery is retried.
	HeaderWebhookID = "X-Sagad-Idempotency-Key"

	maxWebhookBytes = 1 << 20 // 1 MiB.
	// webhookRetention is how long a processed delivery is remembered. It must
	// outlast the replay window, and covers senders that retry for hours.
	webhookRetention = 24 * time.Hour
)

var (
	errWebhookNoID       = errors.New("webhook: missing " + HeaderWebhookID + " header")
	errWebhookReplayed   = errors.New("webhook: signature was already used under another " + HeaderWebhookID)
	errWebhookInProgress = errors.New("webhook: this delivery is still being processed")
)

type webhookDelivery struct {
	signature string
	done      bool
	expires   time.Time
}

type webhookHandler struct {
	secret  []byte
	process func(body []byte) error
	now     func() time.Time

	mu   sync.Mutex
	seen map[string]webhookDelivery // by HeaderWebhookID
}

// NewWebhookHandler returns a receiver for webhooks signed with gate.SignPayload.
// It calls process once per event and answers:
//   - 200 when process succeeded, now or for an earlier delivery of the same event;
//   - 401 when the signature is wrong or the timestamp is outside the replay window;
//   - 400 without an ID, and 409 when a signature is replayed under another ID or
//     the same event is still being processed;
//   - 500 when process failed. The event is forgotten, so that a retry runs it again.
//
// The ID header is not part of the signature, so two different events need
// different bodies or timestamps. Deliveries are remembered in memory only.
func NewWebhookHandler(secret []byte, process func(body []byte) error) http.Handler {
	return &webhookHandler{secret: secret, process: process, now: time.Now, seen: map[string]webhookDelivery{}}
}

func (h *webhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBytes))
	if err != nil {
		http.Error(w, "request body too large or unreadable", http.StatusBadRequest)
		return
	}
	signature := strings.TrimSpace(r.Header.Get(gate.HeaderSignature))
	if err := gate.VerifySignature(h.secret, r.Header.Get(gate.HeaderTimestamp), signature, body, h.now()); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	id := strings.TrimSpace(r.Header.Get(HeaderWebhookID))
	duplicate, err := h.claim(id, signature)
	switch {
	case errors.Is(err, errWebhookNoID):
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	case err != nil:
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if !duplicate {
		done := false
		defer func() { h.finish(id, done) }() // also when process panics
		if err := h.process(body); err != nil {
			http.Error(w, "webhook processing failed", http.StatusInternalServerError)
			return
		}
		done = true
	}
	w.WriteHeader(http.StatusOK)
}

// claim reserves id for this delivery, or reports that it was already processed.
func (h *webhookHandler) claim(id, signature string) (duplicate bool, err error) {
	if id == "" {
		return false, errWebhookNoID
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	replayed := false
	for seenID, d := range h.seen {
		switch {
		case d.done && now.After(d.expires):
			delete(h.seen, seenID)
		case seenID != id && d.signature == signature:
			replayed = true
		}
	}
	if d, ok := h.seen[id]; ok {
		if !d.done {
			return false, errWebhookInProgress
		}
		return true, nil
	}
	if replayed {
		return false, errWebhookReplayed
	}
	h.seen[id] = webhookDelivery{signature: signature}
	return false, nil
}

func (h *webhookHandler) finish(id string, done bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !done {
		delete(h.seen, id)
		return
	}
	d := h.seen[id]
	d.done, d.expires = true, h.now().Add(webhookRetention)
	h.seen[id] = d
}

// webhookAttempt is one signed request to the receiver under test.
type webhookAttempt struct {
	name      string
	id        string
	timestamp int64
	signature string // empty: the header is left out
	body      []byte
}

// runWebhookMode sends signed deliveries to a live receiver and checks each
// answer against the state the probe reads: a valid delivery must change it, and
// tampered, expired, and repeated ones must not.
func runWebhookMode(ctx context.Context, opts Options) (*Report, error) {
	target, err := url.Parse(opts.WebhookURL)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return nil, errors.New("verify: --webhook-url must be an absolute http(s) URL")
	}
	if opts.ProbeCmd == "" {
		return nil, errors.New("verify: --probe is required with --webhook-url, to see what a delivery changed")
	}
	secret := os.Getenv(opts.WebhookSecretEnv)
	if secret == "" {
		return nil, fmt.Errorf("verify: webhook secret env var %q is empty", opts.WebhookSecretEnv)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	payload := opts.Input
	if len(payload) == 0 {
		payload = map[string]any{"event": "sagad.verify"}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("verify: encode webhook payload: %w", err)
	}

	client := &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	signed := func(name, id string, at time.Time) webhookAttempt {
		ts := at.Unix()
		return webhookAttempt{name: name, id: id, timestamp: ts, signature: gate.SignPayload([]byte(secret), ts, body), body: body}
	}
	probe := func() (string, any, error) {
		raw, _, err := runSubprocess(ctx, timeout, opts.ProbeCmd, append(os.Environ(), opts.ExtraEnv...))
		if err != nil {
			return "", nil, fmt.Errorf("probe failed: %w", err)
		}
		canon, val := ParseNormalizedState(raw, opts.IgnoreFields)
		return canon, val, nil
	}
	settle := func() {
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(opts.SettleMs) * time.Millisecond):
		}
	}

	// unchanged sends each attempt, and passes if its status is allowed and the state stays as it was.
	unchanged := func(pass string, allowed func(status int) bool, attempts ...webhookAttempt) (PhaseStatus, string, string, string) {
		before, beforeVal, err := probe()
		if err != nil {
			return StatusFail, err.Error(), "", ""
		}
		for _, a := range attempts {
			status, sendErr := a.send(ctx, client, opts.WebhookURL)
			settle()
			after, afterVal, err := probe()
			if err != nil {
				return StatusFail, fmt.Sprintf("%s: %v", a.name, err), before, ""
			}
			if after != before {
				_, diff := ComputeStateDiffs(beforeVal, afterVal, before, after)
				return StatusFail, fmt.Sprintf("%s: HTTP %d, but it changed state: %s", a.name, status, diff), before, after
			}
			if sendErr != nil {
				return StatusFail, fmt.Sprintf("%s: %v", a.name, sendErr), before, after
			}
			if !allowed(status) {
				return StatusFail, fmt.Sprintf("%s: unexpected HTTP %d", a.name, status), before, after
			}
		}
		return StatusPass, pass, before, before
	}

	report := &Report{ToolName: "webhook " + target.Host, Mode: ModeWebhook}
	first := signed("valid delivery", newCallKey(), time.Now())
	add := func(name PhaseName, fn func() (PhaseStatus, string, string, string)) {
		report.Phases = append(report.Phases, runTimedPhase(name, func() (PhaseStatus, string, string, string) {
			// A receiver that refuses valid deliveries would pass the other phases for the wrong reason.
			if len(report.Phases) > 0 && report.Phases[0].Status != StatusPass {
				return StatusSkip, "skipped because " + string(PhaseWebhookValid) + " did not pass", "", ""
			}
			status, detail, before, after := fn()
			return status, redact.Scrub(detail, secret), redact.Scrub(before, secret), redact.Scrub(after, secret)
		}))
	}

	add(PhaseWebhookValid, func() (PhaseStatus, string, string, string) {
		before, _, err := probe()
		if err != nil {
			return StatusFail, err.Error(), "", ""
		}
		status, err := first.send(ctx, client, opts.WebhookURL)
		if err != nil {
			return StatusFail, err.Error(), before, ""
		}
		if !webhookAccepted(status) {
			return StatusFail, fmt.Sprintf("correctly signed delivery got HTTP %d, want 2xx", status), before, ""
		}
		settle()
		after, _, err := probe()
		if err != nil {
			return StatusFail, err.Error(), before, ""
		}
		if after == before {
			return StatusFail, fmt.Sprintf("HTTP %d, but the probe saw no change, so the other phases would prove nothing", status), before, after
		}
		return StatusPass, "correctly signed delivery was accepted and changed state", before, after
	})
	add(PhaseWebhookTampered, func() (PhaseStatus, string, string, string) {
		now := time.Now()
		// A trailing space changes the signed bytes, but the body stays the same JSON.
		changed := signed("body changed after signing", newCallKey(), now)
		changed.body = append(bytes.Clone(body), ' ')
		wrongKey := signed("signed with another secret", newCallKey(), now)
		wrongKey.signature = gate.SignPayload([]byte(secret+"x"), wrongKey.timestamp, body)
		moved := signed("timestamp changed after signing", newCallKey(), now)
		moved.timestamp++
		unsigned := signed("no signature", newCallKey(), now)
		unsigned.signature = ""
		return unchanged("changed body, wrong secret, changed timestamp, and missing signature were all rejected",
			webhookRejected, changed, wrongKey, moved, unsigned)
	})
	add(PhaseWebhookExpired, func() (PhaseStatus, string, string, string) {
		outside := (gate.MaxReplaySkewSeconds + 60) * time.Second
		return unchanged(fmt.Sprintf("signed deliveries %s in the past and in the future were rejected", outside), webhookRejected,
			signed("old timestamp", newCallKey(), time.Now().Add(-outside)),
			signed("future timestamp", newCallKey(), time.Now().Add(outside)))
	})
	add(PhaseWebhookDuplicate, func() (PhaseStatus, string, string, string) {
		// The same bytes again may be answered or refused. Neither may run the event twice.
		status, detail, before, after := unchanged("", func(s int) bool { return webhookAccepted(s) || webhookRejected(s) },
			webhookAttempt{"exact replay", first.id, first.timestamp, first.signature, first.body})
		if status != StatusPass {
			return status, detail, before, after
		}
		// A sender retries with a new timestamp, and goes on until it gets a 2xx.
		return unchanged("exact replay and freshly signed retry of the same event changed nothing", webhookAccepted,
			signed("retry with a new signature", first.id, time.Now().Add(time.Second)))
	})
	report.finalize()
	return report, nil
}

// send posts the attempt and returns the HTTP status. Errors leave out the URL,
// because the path of a webhook URL is often a secret.
func (a webhookAttempt) send(ctx context.Context, client *http.Client, target string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(a.body))
	if err != nil {
		return 0, errors.New("build webhook request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderWebhookID, a.id)
	req.Header.Set(gate.HeaderTimestamp, strconv.FormatInt(a.timestamp, 10))
	if a.signature != "" {
		req.Header.Set(gate.HeaderSignature, a.signature)
	}
	resp, err := client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return 0, fmt.Errorf("no answer: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, nil
}

func webhookAccepted(status int) bool { return status >= 200 && status < 300 }

// webhookRejected excludes 408 and 429, which ask the sender to try again.
func webhookRejected(status int) bool {
	return status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests
}
