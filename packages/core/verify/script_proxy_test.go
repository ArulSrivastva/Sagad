package verify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
)

func TestScriptModeFaultProxy(t *testing.T) {
	// Commands run under sh -c, or cmd /C on Windows. Both ship curl.
	proxyURL, noop, swallow := `"$SAGAD_FAULT_PROXY_URL/act"`, "true", " || true"
	if runtime.GOOS == "windows" {
		proxyURL, noop, swallow = "%SAGAD_FAULT_PROXY_URL%/act", "exit /b 0", " || exit /b 0"
	}
	post := "curl -fsS -X POST " + proxyURL
	del := "curl -fsS -X DELETE " + proxyURL
	tests := []struct {
		name, act, undo string
		timeout, revoke PhaseStatus
	}{
		{"loud failures", post, del, StatusPass, StatusPass},
		{"swallows errors", post + swallow, del + swallow, StatusFail, StatusFail},
		{"bypasses proxy", noop, noop, StatusUnverified, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var count atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPost:
					count.Store(1)
				case http.MethodDelete:
					count.Store(0)
				}
				_, _ = io.WriteString(w, strconv.FormatInt(count.Load(), 10))
			}))
			defer srv.Close()

			report, err := Run(context.Background(), Options{
				Mode:               ModeScript,
				ProbeCmd:           "curl -fsS " + srv.URL,
				ActCmd:             tc.act,
				UndoCmd:            tc.undo,
				FaultProxyUpstream: srv.URL,
			})
			if err != nil {
				t.Fatal(err)
			}
			got := map[PhaseName]PhaseStatus{}
			for _, p := range report.Phases {
				got[p.Phase] = p.Status
			}
			if got[PhaseMidForwardTimeout] != tc.timeout {
				t.Errorf("timeout phase = %s, want %s\n%s", got[PhaseMidForwardTimeout], tc.timeout, report.FormatTable())
			}
			// A no-op act fails before revocation, so there is nothing to assert.
			if tc.revoke != "" && got[PhaseMidflightPermissionRevoke] != tc.revoke {
				t.Errorf("revoke phase = %s, want %s\n%s", got[PhaseMidflightPermissionRevoke], tc.revoke, report.FormatTable())
			}
		})
	}
}

func TestNewScriptFaultProxyRejectsUnsafeUpstream(t *testing.T) {
	tests := []struct{ name, url string }{
		{"no scheme", "localhost:80"},
		{"file scheme", "file:///etc/passwd"},
		{"credentials", "http://u:p@example.com"},
		{"base path", "http://example.com/v1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if fp, err := newScriptFaultProxy(tc.url); err == nil {
				fp.close()
				t.Fatal("want error")
			}
		})
	}
}