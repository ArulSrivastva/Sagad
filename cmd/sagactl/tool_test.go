package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
)

func TestToolBreakerStatusAndResetCLI(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "toolcli.db")
	st, err := ledger.NewSQLiteStore(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.WithTx(ctx, func(tx ledger.Tx) error {
		return tx.UpsertToolBreaker(ctx, &ledger.ToolBreaker{
			ToolName:                "order.refund",
			State:                   "OPEN_REQUIRE_APPROVAL",
			ConsecutiveUndoFailures: 3,
			Threshold:               3,
			TrippedAt:               &now,
			LastErrorRedacted:       "http 500 boom",
			UpdatedAt:               now,
		})
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 1. status shows OPEN_REQUIRE_APPROVAL
	var out, errBuf bytes.Buffer
	root := newRootCmd(&out, &errBuf)
	root.SetArgs([]string{"tool", "status", "--db", dbPath})
	if err := root.Execute(); err != nil {
		t.Fatalf("tool status: %v", err)
	}
	if !strings.Contains(out.String(), "OPEN_REQUIRE_APPROVAL") || !strings.Contains(out.String(), "order.refund") {
		t.Fatalf("unexpected tool status output:\n%s", out.String())
	}

	// 2. reset without --reason fails
	out.Reset()
	root2 := newRootCmd(&out, &errBuf)
	root2.SetArgs([]string{"tool", "reset", "order.refund", "--db", dbPath, "--force"})
	if err := root2.Execute(); err == nil {
		t.Fatal("expected tool reset without --reason to fail")
	}

	// 3. reset without --verify-manifest or --force fails
	root3 := newRootCmd(&out, &errBuf)
	root3.SetArgs([]string{"tool", "reset", "order.refund", "--db", dbPath, "--reason", "ops"})
	if err := root3.Execute(); err == nil {
		t.Fatal("expected tool reset without --verify-manifest/--force to fail")
	}

	// 4. --verify-manifest against broken target fails with exit code 2 and leaves breaker OPEN!
	brokenTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/probe":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"active":true}`))
		case "/act":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/undo":
			// Lying no-op undo! Does NOT change /probe result.
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer brokenTarget.Close()

	manifestPath := filepath.Join(t.TempDir(), "order_refund.yaml")
	manifestYAML := `apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: order.refund
  version: 0.1.0
spec:
  reversibility: reversible
  driver: http
  inputSchema: { type: object }
  preflight:
    timeoutMs: 1000
    method: GET
    url: "https://example.invalid/probe"
    extract: { active: "$.active" }
  forward:
    timeoutMs: 1000
    method: POST
    url: "https://example.invalid/act"
  compensate:
    timeoutMs: 1000
    method: DELETE
    url: "https://example.invalid/undo"
`
	if err := os.WriteFile(manifestPath, []byte(manifestYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	root4 := newRootCmd(&out, &errBuf)
	root4.SetArgs([]string{
		"tool", "reset", "order.refund",
		"--db", dbPath,
		"--reason", "testing broken target",
		"--verify-manifest", manifestPath,
		"--target-url", brokenTarget.URL,
	})
	execErr := root4.Execute()
	var ec *exitCodeError
	if !errors.As(execErr, &ec) || ec.code != 2 {
		t.Fatalf("expected exit code 2 keeping breaker open on failed verify, got %v\nout:\n%s", execErr, out.String())
	}

	// Verify breaker is still OPEN!
	out.Reset()
	root5 := newRootCmd(&out, &errBuf)
	root5.SetArgs([]string{"tool", "status", "--db", dbPath, "--format", "json"})
	_ = root5.Execute()
	if !strings.Contains(out.String(), "OPEN_REQUIRE_APPROVAL") {
		t.Fatalf("expected breaker still open after failed verify, got:\n%s", out.String())
	}

	// 5. --force resets breaker cleanly and records audit log.
	out.Reset()
	root6 := newRootCmd(&out, &errBuf)
	root6.SetArgs([]string{"tool", "reset", "order.refund", "--db", dbPath, "--reason", "manual remediation", "--actor", "alice", "--force"})
	if err := root6.Execute(); err != nil {
		t.Fatalf("forced reset failed: %v", err)
	}
	if !strings.Contains(out.String(), "CLOSED") {
		t.Fatalf("expected CLOSED confirmation, got:\n%s", out.String())
	}

	st2, err := ledger.NewSQLiteStore(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	_ = st2.WithTx(ctx, func(tx ledger.Tx) error {
		audits, aErr := tx.ListToolBreakerAudits(ctx, "order.refund")
		if aErr != nil || len(audits) != 1 || !audits[0].Forced || audits[0].Actor != "alice" {
			t.Fatalf("expected audited forced reset, got %+v err=%v", audits, aErr)
		}
		return nil
	})
}
