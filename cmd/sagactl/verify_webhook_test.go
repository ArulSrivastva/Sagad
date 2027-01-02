package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func TestVerifyWebhookCLI(t *testing.T) {
	const secret = "test test test"
	t.Setenv("SAGAD_WEBHOOK_SECRET", secret)
	dir := t.TempDir()
	state, input := filepath.Join(dir, "state.txt"), filepath.Join(dir, "payload.json")
	for path, content := range map[string]string{state: "none", input: `{"customer_id":"cus_1"}`} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	probe := "cat '" + state + "'"
	if runtime.GOOS == "windows" {
		probe = "type " + state
	}
	save := func(body []byte) error { return os.WriteFile(state, body, 0o600) }
	good := httptest.NewServer(verify.NewWebhookHandler([]byte(secret), save))
	defer good.Close()
	wrongSecret := httptest.NewServer(verify.NewWebhookHandler([]byte("another"), save))
	defer wrongSecret.Close()

	var stdout, stderr bytes.Buffer
	if code := run([]string{"verify", "--webhook-url", good.URL, "--probe", probe, "--input", input, "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d, want 0: %s %s", code, stdout.String(), stderr.String())
	}
	var report verify.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Mode != verify.ModeWebhook || report.Passed != 4 || !strings.Contains(report.Phases[0].After, "cus_1") {
		t.Fatalf("unexpected report: %+v", report)
	}

	for _, tt := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"receiver refuses", []string{"--webhook-url", wrongSecret.URL, "--probe", probe}, 2, "want 2xx"},
		{"no probe", []string{"--webhook-url", good.URL}, 1, "--probe is required"},
		{"no secret", []string{"--webhook-url", good.URL, "--probe", probe, "--webhook-secret-env", "SAGAD_TEST_UNSET"}, 1, `"SAGAD_TEST_UNSET" is empty`},
		{"with act", []string{"--webhook-url", good.URL, "--probe", probe, "--act", "true"}, 1, "mutually exclusive"},
		{"with filter-phase", []string{"--webhook-url", good.URL, "--probe", probe, "--filter-phase", "HAPPY_PATH_ROUNDTRIP"}, 1, "not supported in webhook mode"},
		{"with skip-phase", []string{"--webhook-url", good.URL, "--probe", probe, "--skip-phase", "HAPPY_PATH_ROUNDTRIP"}, 1, "not supported in webhook mode"},
		{"with repeat-undo", []string{"--webhook-url", good.URL, "--probe", probe, "--repeat-undo", "3"}, 1, "only supported in script mode"},
		{"with a chain", []string{"--webhook-url", good.URL, "--chain", "chain.yaml"}, 1, "chain webhook-url"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stdout.Reset()
			stderr.Reset()
			code := run(append([]string{"verify"}, tt.args...), &stdout, &stderr)
			out := stdout.String() + stderr.String()
			if code != tt.code || !strings.Contains(out, tt.want) || strings.Contains(out, secret) {
				t.Fatalf("exit %d, want %d with %q:\n%s", code, tt.code, tt.want, out)
			}
		})
	}
}
