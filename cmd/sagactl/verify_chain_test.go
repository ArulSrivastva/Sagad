package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

// writeDemoChain credits two customers of the demo Stripe server with one manifest.
func writeDemoChain(t *testing.T, breakUndo bool) string {
	t.Helper()
	t.Setenv("CHAIN_STRIPE_KEY", "demo_sk_local")
	srv := newDemoStripeServer(breakUndo)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	if _, err := writeDemoManifest(dir, "credit.yaml", srv.URL); err != nil {
		t.Fatal(err)
	}
	content := "name: two-credits\nsteps:\n"
	for _, name := range []string{"buyer", "seller"} {
		content += fmt.Sprintf(`  - name: %s
    manifest: credit.yaml
    targetUrl: %s
    stripeTestKeyEnv: CHAIN_STRIPE_KEY
    inputFile: %s.json
`, name, srv.URL, name)
		input := fmt.Sprintf(`{"customer_id":"cus_%s","amount_cents":4500,"currency":"usd","reason":"late"}`, name)
		if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(input), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "chain.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVerifyChainCommand(t *testing.T) {
	honest, broken := writeDemoChain(t, false), writeDemoChain(t, true)
	out := t.TempDir()
	junitPath, leftoversPath := filepath.Join(out, "chain.xml"), filepath.Join(out, "leftovers.json")

	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		stdout []string
		stderr string
	}{
		{"table", []string{"--chain", honest}, 0, []string{"two-credits (mode=chain)", "CHAIN_CRASH_1_2", "Summary: 2 passed, 0 failed, 0 unverified, 1 skipped"}, ""},
		{"markdown", []string{"--chain", broken, "--markdown", "--junit-out", junitPath, "--leftovers-out", leftoversPath}, 2,
			[]string{"| `CHAIN_CRASH_1_2` | **FAIL** |", `step 1 (buyer) is COMPENSATED, its target is not back at the baseline: $.prior_balance: want 0, got -4500`}, "2 phase(s) failed"},
		{"no file", []string{"--chain", "nope.yaml"}, 1, nil, "read chain file"},
		{"with a manifest", []string{"--chain", honest, "--manifest", "x.yaml"}, 1, nil, "[chain manifest] were all set"},
		{"with a suite", []string{"--chain", honest, "--suite", "x.yaml"}, 1, nil, "[chain suite] were all set"},
		{"with a script", []string{"--chain", honest, "--probe", "x"}, 1, nil, "[chain probe] were all set"},
		{"with an MCP server", []string{"--chain", honest, "--mcp-cmd", "x"}, 1, nil, "[chain mcp-cmd] were all set"},
		{"trials", []string{"--chain", honest, "--trials", "3", "--seed", "7"}, 0, []string{"CHAIN_SEED_7_", "CHAIN_SEED_9_", "order "}, ""},
		{"failing trial", []string{"--chain", broken, "--trials", "1", "--seed", "3", "--markdown"}, 2, []string{"reproduce with --trials 1 --seed 3"}, "1 phase(s) failed"},
		{"seed without trials", []string{"--chain", honest, "--seed", "7"}, 1, nil, "--seed with --chain requires --trials"},
		{"trials without chain", []string{"--manifest", "x.yaml", "--trials", "2"}, 1, nil, "--trials requires --chain"},
		{"no trials", []string{"--chain", honest, "--trials", "0"}, 1, nil, "--trials must be >= 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(append([]string{"verify"}, tc.args...), &stdout, &stderr); code != tc.code {
				t.Fatalf("exit %d, want %d\n%s%s", code, tc.code, stdout.String(), stderr.String())
			}
			for _, want := range tc.stdout {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("missing %q in:\n%s", want, stdout.String())
				}
			}
			if !strings.Contains(stderr.String(), tc.stderr) {
				t.Errorf("missing %q in stderr: %s", tc.stderr, stderr.String())
			}
		})
	}

	raw, err := os.ReadFile(filepath.Clean(junitPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(raw, new(struct{})); err != nil || !strings.Contains(string(raw), `tests="3" failures="2" skipped="1"`) {
		t.Fatalf("unexpected JUnit file (%v):\n%s", err, raw)
	}
	raw, err = os.ReadFile(filepath.Clean(leftoversPath))
	if err != nil {
		t.Fatal(err)
	}
	var lo leftovers.Report
	if err := json.Unmarshal(raw, &lo); err != nil || lo.Target != "two-credits" || len(lo.ResidualDiffs) != 2 || lo.ResidualDiffs[0].Path != "CHAIN_CRASH_1_2 buyer.prior_balance" {
		t.Fatalf("unexpected leftovers (%v):\n%s", err, raw)
	}
}

func TestVerifyChainCommandJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"verify", "--chain", writeDemoChain(t, true), "--json"}, &stdout, &stderr); code != 2 {
		t.Fatalf("exit %d, want 2: %s", code, stderr.String())
	}
	var rep verify.Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("%v:\n%s", err, stdout.String())
	}
	if rep.Mode != verify.ModeChain || rep.Failed != 2 || rep.Skipped != 1 || rep.Phases[2].Detail != "no driftHook for step 1 (buyer)" {
		t.Fatalf("unexpected report:\n%s", stdout.String())
	}
}
