package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/gate"
)

func testNotifier(t *testing.T, url string, allowPrivate bool) *notifier {
	t.Helper()
	n, err := newNotifier(url, allowPrivate)
	if err != nil {
		t.Fatal(err)
	}
	n.backoff = time.Millisecond
	return n
}

func TestNotifySignsAndRedacts(t *testing.T) {
	const secret = "notify-signing-value"
	t.Setenv(notifySecretEnv, secret)
	var verifyErr error
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		verifyErr = gate.VerifySignature([]byte(secret), r.Header.Get(gate.HeaderTimestamp),
			r.Header.Get(gate.HeaderSignature), got, time.Now())
	}))
	defer srv.Close()

	summary := &reportSummary{Failed: 1, Failures: []reportFailure{{
		Status: "fail",
		Detail: "Bearer synthtoken123 and " + secret + " " + strings.Repeat("x", 900),
	}}}
	if err := testNotifier(t, srv.URL, true).send(context.Background(), summary); err != nil {
		t.Fatal(err)
	}
	if verifyErr != nil {
		t.Errorf("signature: %v", verifyErr)
	}
	for _, leak := range []string{"synthtoken123", secret, strings.Repeat("x", 600)} {
		if bytes.Contains(got, []byte(leak)) {
			t.Errorf("payload contains %.20q", leak)
		}
	}
}

func TestNotifyRetries(t *testing.T) {
	tests := []struct {
		name      string
		statuses  []int
		wantCalls int32
		wantErr   bool
	}{
		{name: "first try", statuses: []int{200}, wantCalls: 1},
		{name: "recovers from 503", statuses: []int{503, 429, 204}, wantCalls: 3},
		{name: "gives up", statuses: []int{500, 500, 500}, wantCalls: 3, wantErr: true},
		{name: "no retry on 400", statuses: []int{400}, wantCalls: 1, wantErr: true},
		{name: "redirect not followed", statuses: []int{302}, wantCalls: 1, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				i := int(calls.Add(1)) - 1
				w.Header().Set("Location", "/elsewhere")
				w.WriteHeader(tc.statuses[min(i, len(tc.statuses)-1)])
			}))
			defer srv.Close()
			err := testNotifier(t, srv.URL, true).send(context.Background(), &reportSummary{Failed: 1})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if calls.Load() != tc.wantCalls {
				t.Errorf("calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
		})
	}
}

func TestNotifyBlocksSSRFByDefault(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer srv.Close()

	err := testNotifier(t, srv.URL+"/hook/path-token", false).send(context.Background(), &reportSummary{Failed: 1})
	if err == nil || !strings.Contains(err.Error(), "after 1 attempt") {
		t.Fatalf("want immediate block, got %v", err)
	}
	if strings.Contains(err.Error(), "path-token") {
		t.Errorf("error leaks the URL: %v", err)
	}
	if calls.Load() != 0 {
		t.Error("request reached a loopback server")
	}
}

func TestNotifyDialControl(t *testing.T) {
	tests := []struct {
		addr    string
		blocked bool
	}{
		{"127.0.0.1:80", true}, {"10.1.2.3:80", true}, {"172.16.0.1:80", true},
		{"192.168.1.1:80", true}, {"169.254.169.254:80", true}, {"100.64.0.1:80", true},
		{"0.0.0.0:80", true}, {"[::1]:80", true}, {"[fe80::1]:80", true},
		{"[fd00::1]:80", true}, {"[::ffff:127.0.0.1]:80", true}, {"[64:ff9b::a00:1]:80", true},
		{"224.0.0.1:80", true}, {"93.184.216.34:443", false}, {"[2606:4700::1111]:443", false},
	}
	for _, tc := range tests {
		if got := notifyDialControl("tcp", tc.addr, nil) != nil; got != tc.blocked {
			t.Errorf("%s: blocked = %v, want %v", tc.addr, got, tc.blocked)
		}
	}
}

func TestReportNotifyWebhookFlag(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer srv.Close()

	tests := []struct {
		name, status, url string
		wantCalls         int32
		wantErr           bool
	}{
		{name: "failure notifies", status: "fail", url: srv.URL, wantCalls: 1},
		{name: "unverified notifies", status: "unverified", url: srv.URL, wantCalls: 1},
		{name: "pass is silent", status: "pass", url: srv.URL},
		{name: "bad scheme", status: "fail", url: "file:///etc/passwd", wantErr: true},
		{name: "user info", status: "fail", url: "https://u:p@example.com", wantErr: true}, //nolint:gosec // G101: synthetic
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls.Store(0)
			dir := t.TempDir()
			in := filepath.Join(dir, "r.json")
			body := `{"tool_name":"t","phases":[{"phase":"P","status":"` + tc.status + `"}]}`
			if err := os.WriteFile(in, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			root := newRootCmd(&out, &out)
			root.SetArgs([]string{"report", in, "--out-dir", dir, "--notify-webhook", tc.url, "--allow-private-network"})
			if err := root.Execute(); (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if calls.Load() != tc.wantCalls {
				t.Errorf("calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
		})
	}
}
