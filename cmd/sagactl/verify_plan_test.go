package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestVerifyDryRunNoSideEffects(t *testing.T) {
	var calls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	dir := t.TempDir()
	const private = "private-value-161"
	sentinel := filepath.Join(dir, "executed")
	hook := `echo ` + private + ` > "` + sentinel + `"`
	url := target.URL + "/preview?key=" + private
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"script", []string{"--probe", hook, "--act", hook, "--undo", hook, "--runs", "3", "--reset", hook, "--reset-after", "--torture", "--concurrent-act", hook}},
		{"remote", []string{"--mcp-url", url, "--action-tool", "charge", "--undo-tool", "refund", "--probe-tool", "balance"}},
		{"local", []string{"--mcp-cmd", hook, "--action-tool", "charge", "--undo-tool", "refund", "--mcp-env", "TEST=" + private}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newVerifyCmd()
			cmd.SilenceUsage = true
			var out, diagnostics bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&diagnostics)
			args := []string{"--dry-run", "--json", "--junit-out", filepath.Join(dir, "report.xml"), "--leftovers-out", filepath.Join(dir, "left.json")}
			cmd.SetArgs(append(args, tc.args...))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := cmd.ExecuteContext(ctx); err != nil {
				t.Fatal(err)
			}
			if !json.Valid(out.Bytes()) {
				t.Fatal("expected a JSON plan")
			}
			for _, s := range []string{private, target.URL, sentinel} {
				if strings.Contains(out.String()+diagnostics.String(), s) {
					t.Fatal("raw target or command leaked")
				}
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) > 0 {
				t.Fatalf("unexpected side effects: %v, %v", entries, err)
			}
			if calls.Load() != 0 {
				t.Fatal("dry-run contacted target")
			}
		})
	}
}

func TestVerifyDryRunNoWatchOrEnvLoad(t *testing.T) {
	cmd := newVerifyCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--dry-run", "--probe", "probe", "--act", "act", "--undo", "undo", "--watch-files", "*.txt", "--env-file", filepath.Join(t.TempDir(), "missing.env")})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatal(err)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("entered watch loop")
	}
	if !strings.Contains(out.String(), "HAPPY_PATH_ROUNDTRIP") {
		t.Fatalf("missing planned phase: %s", out.String())
	}
}

func TestVerifyDryRunDefinitions(t *testing.T) {
	manifest := filepath.Join("..", "..", "compensators", "stripe", "customer_balance_credit.yaml")
	before, err := os.ReadFile(filepath.Clean(manifest))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		args, want []string
	}{
		{"manifest", []string{"--manifest", manifest, "--stamp", "--target-url", "https://example.invalid/private-value-161"}, []string{"forward", "compensate", "[redacted]", "MID_FORWARD_TIMEOUT_UNKNOWN"}},
		{"suite", []string{"--suite", filepath.Join("..", "..", "examples", "verify-suite", "suite.yaml")}, []string{"suite", "forward"}},
		{"chain", []string{"--chain", filepath.Join("..", "..", "examples", "verify-chain", "chain.yaml")}, []string{"CHAIN_CRASH_1_2", "CHAIN_TIMEOUT_2_3", "CHAIN_DRIFT_1_2"}},
		{"chain trials", []string{"--chain", filepath.Join("..", "..", "examples", "verify-chain", "chain.yaml"), "--trials", "2", "--seed", "7"}, []string{"CHAIN_SEED_7", "CHAIN_SEED_8"}},
		{"default undo retry", []string{"--probe", "probe", "--act", "act", "--undo", "undo"}, []string{"undo retries=1", "IDEMPOTENT_UNDO_REPEAT"}},
		{"repeated undo", []string{"--probe", "probe", "--act", "act", "--undo", "undo", "--repeat-undo", "5"}, []string{"undo retries=4"}},
		{"filtered", []string{"--probe", "probe", "--act", "act", "--undo", "undo", "--filter-phase", "CLIENT_RETRY_DEDUP"}, []string{"CLIENT_RETRY_DEDUP"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newVerifyCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(append([]string{"--dry-run"}, tc.args...))
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("missing %q in plan: %s", want, out.String())
				}
			}
			if strings.Contains(out.String(), "private-value-161") || strings.Contains(out.String(), "https://") {
				t.Fatal("unredacted URL")
			}
			if tc.name == "filtered" && strings.Contains(out.String(), "HAPPY_PATH_ROUNDTRIP") {
				t.Fatal("filter ignored")
			}
			if tc.name == "chain trials" && strings.Contains(out.String(), "CHAIN_CRASH") {
				t.Fatal("planned a file-order row for trials")
			}
		})
	}
	after, err := os.ReadFile(filepath.Clean(manifest))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("dry run modified the manifest")
	}
}
