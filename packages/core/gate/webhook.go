package gate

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
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// HeaderTimestamp carries the Unix timestamp (seconds) on gate webhooks and callbacks.
	HeaderTimestamp = "X-Sagad-Timestamp"
	// HeaderSignature carries v1=<hex(HMAC-SHA256(secret, timestamp + "." + body))>.
	HeaderSignature = "X-Sagad-Signature"
	// MaxReplaySkewSeconds limits inbound callback timestamp skew to +/-300s.
	MaxReplaySkewSeconds = 300
	maxCallbackBytes     = 1 << 20 // 1 MiB.
)

// GatePayload is emitted to the configured outbound approval webhook URL.
type GatePayload struct {
	RunID         string         `json:"run_id"`
	StepSeq       int            `json:"step_seq"`
	ToolName      string         `json:"tool_name"`
	Reversibility string         `json:"reversibility"`
	Input         map[string]any `json:"input,omitempty"`
	PreSnapshot   map[string]any `json:"pre_snapshot,omitempty"`
	Reason        string         `json:"reason,omitempty"`
	TimestampUnix int64          `json:"timestamp_unix"`
}

// CallbackDecision is the signed JSON body expected on inbound gate callbacks.
type CallbackDecision struct {
	RunID      string `json:"run_id"`
	StepSeq    int    `json:"step_seq"`
	Decision   string `json:"decision"` // "approve" or "reject"
	OperatorID string `json:"operator_id"`
	Reason     string `json:"reason"`
}

// SignPayload computes v1=<hex(HMAC-SHA256(secret, timestamp + "." + body))>.
func SignPayload(secret []byte, timestampUnix int64, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(strconv.FormatInt(timestampUnix, 10) + "."))
	mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature checks timestamp freshness (+/-300s) and constant-time HMAC-SHA256 equality.
func VerifySignature(secret []byte, tsHeader, sigHeader string, body []byte, now time.Time) error {
	if len(secret) == 0 {
		return errors.New("gate: webhook secret not configured")
	}
	tsUnix, err := strconv.ParseInt(strings.TrimSpace(tsHeader), 10, 64)
	if err != nil {
		return errors.New("gate: invalid X-Sagad-Timestamp header")
	}
	skew := now.Unix() - tsUnix
	if skew < -MaxReplaySkewSeconds || skew > MaxReplaySkewSeconds {
		return fmt.Errorf("gate: callback timestamp outside +/-%ds replay window", MaxReplaySkewSeconds)
	}
	expected := SignPayload(secret, tsUnix, body)
	if !hmac.Equal([]byte(expected), []byte(strings.TrimSpace(sigHeader))) {
		return errors.New("gate: invalid X-Sagad-Signature")
	}
	return nil
}

// postSignedWebhook sends a signed JSON payload to webhookURL.
func (s *Service) postSignedWebhook(ctx context.Context, payload GatePayload) error {
	if s.cfg.WebhookURL == "" {
		return nil
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(payload.TimestampUnix, 10))
	if len(s.cfg.WebhookSecret) > 0 {
		req.Header.Set(HeaderSignature, SignPayload(s.cfg.WebhookSecret, payload.TimestampUnix, body))
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("gate: webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// HandleCallbackHTTP verifies an inbound HMAC-signed operator decision callback
// and dispatches it to ApproveStep or RejectStep.
func (s *Service) HandleCallbackHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCallbackBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "request body too large or unreadable", http.StatusBadRequest)
		return
	}
	if err := VerifySignature(s.cfg.WebhookSecret, r.Header.Get(HeaderTimestamp), r.Header.Get(HeaderSignature), body, s.nowFn()); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	var dec CallbackDecision
	if err := json.Unmarshal(body, &dec); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	var actionErr error
	switch strings.ToLower(strings.TrimSpace(dec.Decision)) {
	case "approve":
		actionErr = s.ApproveStep(r.Context(), dec.RunID, dec.StepSeq, dec.OperatorID, dec.Reason)
	case "reject":
		actionErr = s.RejectStep(r.Context(), dec.RunID, dec.StepSeq, dec.OperatorID, dec.Reason)
	default:
		http.Error(w, "decision must be approve or reject", http.StatusBadRequest)
		return
	}
	if actionErr != nil {
		if errors.Is(actionErr, ErrConflict) {
			http.Error(w, actionErr.Error(), http.StatusConflict)
			return
		}
		http.Error(w, actionErr.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "decision": dec.Decision})
}
