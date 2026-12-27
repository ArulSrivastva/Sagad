package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileAnchorAndVerifyAgainstAnchor(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	path := filepath.Join(t.TempDir(), "anchors.jsonl")
	fa := NewFileAnchor(path)

	cp, err := BuildCheckpoint(key, "run_1", "COMPENSATED", 5, "abc123", time.Now())
	if err != nil {
		t.Fatalf("BuildCheckpoint: %v", err)
	}
	if err := fa.Anchor(context.Background(), cp); err != nil {
		t.Fatalf("Anchor: %v", err)
	}

	loaded, err := LoadAnchorCheckpoints(path, "run_1")
	if err != nil {
		t.Fatalf("LoadAnchorCheckpoints: %v", err)
	}
	if len(loaded) != 1 || loaded[0].HeadHash != "abc123" {
		t.Fatalf("unexpected loaded checkpoints: %+v", loaded)
	}

	// Matching ledger passes.
	if err := VerifyAgainstAnchor(key, &VerifyResult{RunID: "run_1", Valid: true, EventCount: 5, HeadHash: "abc123"}, loaded[0]); err != nil {
		t.Fatalf("expected matching anchor to pass: %v", err)
	}
	// Truncated ledger fails loudly.
	if err := VerifyAgainstAnchor(key, &VerifyResult{RunID: "run_1", Valid: true, EventCount: 4, HeadHash: "abc123"}, loaded[0]); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncation error, got: %v", err)
	}
	// Forked ledger fails loudly.
	if err := VerifyAgainstAnchor(key, &VerifyResult{RunID: "run_1", Valid: true, EventCount: 5, HeadHash: "deadbeef"}, loaded[0]); err == nil || !strings.Contains(err.Error(), "forked") {
		t.Fatalf("expected fork error, got: %v", err)
	}
	// Tampered signature fails loudly.
	bad := loaded[0]
	bad.Signature = "0000"
	if err := VerifyAgainstAnchor(key, &VerifyResult{RunID: "run_1", Valid: true, EventCount: 5, HeadHash: "abc123"}, bad); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("expected signature error, got: %v", err)
	}
}

func TestWebhookAnchorSSRFAndDelivery(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")

	// Non-HTTPS rejected when allowPrivate is false.
	if _, err := NewWebhookAnchor("http://127.0.0.1:8080/hook", key, false); err == nil {
		t.Fatal("expected plain HTTP webhook anchor to be rejected")
	}

	var gotSig string
	var gotCP AnchorCheckpoint
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Sagad-Anchor-Signature")
		_ = json.NewDecoder(r.Body).Decode(&gotCP)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	wh, err := NewWebhookAnchor(srv.URL, key, true)
	if err != nil {
		t.Fatalf("NewWebhookAnchor: %v", err)
	}
	cp, err := BuildCheckpoint(key, "run_2", "COMPENSATED", 2, "head999", time.Now())
	if err != nil {
		t.Fatalf("BuildCheckpoint: %v", err)
	}
	if err := wh.Anchor(context.Background(), cp); err != nil {
		t.Fatalf("WebhookAnchor.Anchor: %v", err)
	}
	if gotCP.RunID != "run_2" || gotSig == "" {
		t.Fatalf("unexpected webhook delivery: cp=%+v sig=%q", gotCP, gotSig)
	}
}
