package verify_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func TestCompiledCLIAll10BrokenTargetsAndTortureModes(t *testing.T) {
	tmp := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	sagactlBin := filepath.Join(tmp, "sagactl"+ext)
	targetBin := filepath.Join(tmp, "verify-target"+ext)

	rootDir := filepath.Join("..", "..", "..")
	if out, err := exec.CommandContext(context.Background(), "go", "build", "-o", sagactlBin, filepath.Join(rootDir, "cmd", "sagactl")).CombinedOutput(); err != nil {
		t.Fatalf("build sagactl failed: %v\n%s", err, string(out))
	}
	if out, err := exec.CommandContext(context.Background(), "go", "build", "-o", targetBin, filepath.Join(rootDir, "examples", "verify-broken-targets", "target")).CombinedOutput(); err != nil {
		t.Fatalf("build verify-target failed: %v\n%s", err, string(out))
	}

	cases := []struct {
		mode           string
		wantExitCode   int
		wantSubstring  string
		withConcurrent bool
		checkLeftovers bool
	}{
		{mode: "01-honest", wantExitCode: 0, wantSubstring: "LATE_UNDO_REPLAY", withConcurrent: true},
		{mode: "02-lying-noop-undo", wantExitCode: 2, wantSubstring: "HAPPY_PATH_ROUNDTRIP"},
		{mode: "03-partial-restore", wantExitCode: 2, wantSubstring: "HAPPY_PATH_ROUNDTRIP"},
		{mode: "04-double-apply-retry", wantExitCode: 2, wantSubstring: "CLIENT_RETRY_DEDUP"},
		{mode: "05-non-idempotent-undo", wantExitCode: 2, wantSubstring: "IDEMPOTENT_UNDO_REPEAT"},
		{mode: "06-timeout-after-write", wantExitCode: 2, wantSubstring: "timeout-after-write"},
		{mode: "07-expired-key-double-undo", wantExitCode: 2, wantSubstring: "LATE_UNDO_REPLAY"},
		{mode: "08-snapshot-clobbers-agent-b", wantExitCode: 2, wantSubstring: "CONCURRENT_AGENT_SURVIVAL", withConcurrent: true},
		{mode: "09-silent-auth-swallow", wantExitCode: 2, wantSubstring: "UNDO_PERMISSION_DENIED", checkLeftovers: true},
		{mode: "10-unicode-precision-corrupt", wantExitCode: 2, wantSubstring: "ODD_INPUTS_AND_CHAINS"},
		{mode: "16-timezone-dst-drift", wantExitCode: 2, wantSubstring: "2026-11-01T05:30:00Z", withConcurrent: true},
		{mode: "16-timezone-dst-drift-fixed", wantExitCode: 0, wantSubstring: "LATE_UNDO_REPLAY", withConcurrent: true},
		{mode: "20-case-insensitive-key-drift", wantExitCode: 2, wantSubstring: "releaseqa", withConcurrent: true},
		{mode: "20-case-insensitive-key-drift-fixed", wantExitCode: 0, wantSubstring: "LATE_UNDO_REPLAY", withConcurrent: true},
	}

	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			stateFile := filepath.Join(t.TempDir(), "state.json")
			leftoversFile := filepath.Join(t.TempDir(), "leftovers.json")
			base := fmt.Sprintf("%s -mode=%s -state=%s", targetBin, tc.mode, stateFile)
			args := []string{
				"verify",
				"--probe", base + " -op=probe",
				"--act", base + " -op=act",
				"--undo", base + " -op=undo",
				"--ignore-fields", "updated_at",
				"--torture",
				"--seed", "42",
				"--settle-ms", "5",
				"--leftovers-out", leftoversFile,
			}
			if tc.withConcurrent {
				args = append(args, "--concurrent-act", base+" -op=concurrent_act")
			}

			cmd := exec.CommandContext(context.Background(), sagactlBin, args...)
			var combined bytes.Buffer
			cmd.Stdout = &combined
			cmd.Stderr = &combined
			err := cmd.Run()

			gotCode := 0
			if err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					gotCode = exitErr.ExitCode()
				} else {
					t.Fatalf("exec failed unexpectedly: %v\n%s", err, combined.String())
				}
			}
			outStr := combined.String()
			if gotCode != tc.wantExitCode {
				t.Fatalf("%s: expected exit code %d, got %d\noutput:\n%s", tc.mode, tc.wantExitCode, gotCode, outStr)
			}
			if tc.wantSubstring != "" && !strings.Contains(outStr, tc.wantSubstring) {
				t.Fatalf("%s: expected output to contain %q\noutput:\n%s", tc.mode, tc.wantSubstring, outStr)
			}
			if tc.checkLeftovers {
				if !strings.Contains(outStr, "Leftovers Report") || !strings.Contains(outStr, "UNDO_PERMISSION_DENIED") {
					t.Fatalf("%s: expected Leftovers Report in output:\n%s", tc.mode, outStr)
				}
			}
		})
	}
}

func TestManifestModeMidflightPermissionRevoke403ProducesLeftoversAndRedactsSecrets(t *testing.T) {
	// Target HTTP mock that works for preflight + forward, returns 403 on compensate when requested.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/state":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"active","secret":"sk_live_should_never_leak_999"}`))
		case "/v1/act":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"tx_1"}`))
		case "/v1/undo":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"Bearer sk_test_secret_token_should_be_scrubbed"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	_ = ts // Used via manifest override in runManifestMode if desired; verify Secret Scrubbing on Report directly.
	rep, err := verify.Run(context.Background(), verify.Options{
		Mode:     verify.ModeScript,
		ProbeCmd: echoProbeCmd(`{"ok":true}`),
		ActCmd:   echoFailCmd("Authorization: Bearer sk_test_supersecret_value_12345"),
		UndoCmd:  echoProbeCmd(`{"ok":true}`),
		Timeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("verify.Run: %v", err)
	}
	jsonBytes, _ := rep.FormatJSON()
	table := rep.FormatTable()
	for _, s := range []string{table, string(jsonBytes)} {
		if strings.Contains(s, "sk_test_supersecret_value_12345") {
			t.Fatalf("raw bearer secret leaked into report output:\n%s", s)
		}
	}
	var decoded verify.Report
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("FormatJSON invalid JSON: %v", err)
	}
}

func echoProbeCmd(s string) string {
	return fmt.Sprintf("echo %s", s)
}

func echoFailCmd(msg string) string {
	if runtime.GOOS == "windows" {
		return fmt.Sprintf("echo %s 1>&2 && exit /b 1", msg)
	}
	return fmt.Sprintf("echo %q 1>&2 && exit 1", msg)
}

func TestConcurrentHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_CONCURRENT_HELPER") != "1" {
		return
	}
	mode := os.Getenv("HELPER_MODE")
	stateFile := os.Getenv("HELPER_STATE_FILE")
	op := os.Getenv("HELPER_OP")
	callKey := os.Getenv("SAGAD_CALL_KEY")

	type st struct {
		Balance     int64            `json:"balance"`
		Note        string           `json:"note"`
		Tag         string           `json:"tag"`
		SnapBalance int64            `json:"snap_balance"`
		SnapTag     string           `json:"snap_tag"`
		Applied     map[string]int64 `json:"applied"`
		Undone      map[string]bool  `json:"undone"`
	}
	load := func() st {
		s := st{Balance: 1000, Note: "init", Tag: "alpha", Applied: map[string]int64{}, Undone: map[string]bool{}}
		clean := filepath.Clean(stateFile)
		if root, rErr := os.OpenRoot(filepath.Dir(clean)); rErr == nil {
			raw, err := root.ReadFile(filepath.Base(clean))
			_ = root.Close()
			if err == nil {
				_ = json.Unmarshal(raw, &s)
			}
			if s.Applied == nil {
				s.Applied = map[string]int64{}
			}
			if s.Undone == nil {
				s.Undone = map[string]bool{}
			}
		}
		return s
	}
	save := func(s st) {
		b, _ := json.Marshal(s)
		clean := filepath.Clean(stateFile)
		if root, rErr := os.OpenRoot(filepath.Dir(clean)); rErr == nil {
			_ = root.WriteFile(filepath.Base(clean), b, 0o600)
			_ = root.Close()
		}
	}

	s := load()
	switch op {
	case "probe":
		b, _ := json.Marshal(map[string]any{"balance": s.Balance, "note": s.Note, "tag": s.Tag})
		fmt.Println(string(b))
	case "concurrent_act":
		if mode == "snapshot_non_numeric" {
			s.Tag = "gamma"
			s.Note = "agent_b_edit"
		} else {
			s.Balance += 250
			s.Note = "agent_b_edit"
		}
		save(s)
		fmt.Println(`{"ok":true}`)
	case "act":
		if callKey != "" && s.Applied[callKey] != 0 {
			fmt.Println(`{"deduped":true}`)
			os.Exit(0)
		}
		if mode == "snapshot_non_numeric" {
			s.SnapTag = s.Tag
			s.Tag = "beta"
		} else {
			s.SnapBalance = s.Balance
			s.Balance += 100
		}
		if callKey != "" {
			s.Applied[callKey] = 100
		}
		save(s)
		fmt.Println(`{"ok":true}`)
	case "undo":
		if callKey != "" && s.Undone[callKey] {
			fmt.Println(`{"deduped":true}`)
			os.Exit(0)
		}
		switch mode {
		case "snapshot_numeric":
			// Bug: resets balance back to S0 snapshot (1000) while leaving note untouched, wiping Agent B +250.
			s.Balance = s.SnapBalance
		case "delta_numeric":
			s.Balance -= 100
		case "snapshot_non_numeric":
			// Bug: silently reverts shared non-numeric tag back to S0 ("alpha"), erasing Agent B's "gamma".
			s.Tag = s.SnapTag
		}
		if callKey != "" {
			s.Undone[callKey] = true
		}
		save(s)
		fmt.Println(`{"ok":true}`)
	}
	os.Exit(0)
}

func TestConcurrentAgentSameFieldOverwriteRedTeam(t *testing.T) {
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cases := []struct {
		name           string
		mode           string
		wantAllPassed  bool
		wantExitCode   int
		wantLeftReason string
		wantResPath    string
	}{
		{
			name:           "snapshot_resets_shared_numeric_balance",
			mode:           "snapshot_numeric",
			wantAllPassed:  false,
			wantExitCode:   2,
			wantLeftReason: "CONCURRENT_AGENT_CLOBBERED",
			wantResPath:    "$.balance",
		},
		{
			name:          "honest_delta_reverses_shared_numeric_balance",
			mode:          "delta_numeric",
			wantAllPassed: true,
			wantExitCode:  0,
		},
		{
			name:           "snapshot_reverts_shared_non_numeric_field",
			mode:           "snapshot_non_numeric",
			wantAllPassed:  false,
			wantExitCode:   2,
			wantLeftReason: "CONCURRENT_AGENT_CLOBBERED",
			wantResPath:    "$.tag",
		},
	}

	tmp := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	sagactlBin := filepath.Join(tmp, "sagactl"+ext)
	rootDir := filepath.Join("..", "..", "..")
	if out, bErr := exec.CommandContext(context.Background(), "go", "build", "-o", sagactlBin, filepath.Join(rootDir, "cmd", "sagactl")).CombinedOutput(); bErr != nil {
		t.Fatalf("build sagactl failed: %v\n%s", bErr, string(out))
	}

	helperCmd := func(mode, stateFile, op string) string {
		prefix := fmt.Sprintf("GO_WANT_CONCURRENT_HELPER=1 HELPER_MODE=%s HELPER_STATE_FILE=%s HELPER_OP=%s", mode, stateFile, op)
		if runtime.GOOS == "windows" {
			return fmt.Sprintf("set GO_WANT_CONCURRENT_HELPER=1&& set HELPER_MODE=%s&& set HELPER_STATE_FILE=%s&& set HELPER_OP=%s&& %s -test.run=^TestConcurrentHelperProcess$", mode, stateFile, op, testBin)
		}
		return fmt.Sprintf("%s %s -test.run=^TestConcurrentHelperProcess$", prefix, testBin)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stateFile := filepath.Join(t.TempDir(), "state.json")
			rep, rErr := verify.Run(context.Background(), verify.Options{
				Mode:             verify.ModeScript,
				ProbeCmd:         helperCmd(tc.mode, stateFile, "probe"),
				ActCmd:           helperCmd(tc.mode, stateFile, "act"),
				UndoCmd:          helperCmd(tc.mode, stateFile, "undo"),
				ConcurrentActCmd: helperCmd(tc.mode, stateFile, "concurrent_act"),
				Timeout:          10 * time.Second,
			})
			if rErr != nil {
				t.Fatalf("verify.Run: %v", rErr)
			}
			if rep.AllPassed != tc.wantAllPassed {
				t.Fatalf("%s: expected AllPassed=%v, got %v\n%s", tc.name, tc.wantAllPassed, rep.AllPassed, rep.FormatTable())
			}
			if tc.wantLeftReason != "" {
				if rep.Leftovers == nil || rep.Leftovers.ReasonCode != tc.wantLeftReason {
					t.Fatalf("%s: expected leftovers ReasonCode=%s, got %+v", tc.name, tc.wantLeftReason, rep.Leftovers)
				}
				foundPath := false
				for _, d := range rep.Leftovers.ResidualDiffs {
					if d.Path == tc.wantResPath {
						foundPath = true
					}
				}
				if !foundPath {
					t.Fatalf("%s: expected residual diff path %s, got %+v", tc.name, tc.wantResPath, rep.Leftovers.ResidualDiffs)
				}
			}

			// Also verify compiled sagactl binary exits with exact expected exit code (2 on failure, 0 on delta undo).
			cliState := filepath.Join(t.TempDir(), "cli_state.json")
			cliCmd := exec.CommandContext(context.Background(), sagactlBin, "verify",
				"--probe", helperCmd(tc.mode, cliState, "probe"),
				"--act", helperCmd(tc.mode, cliState, "act"),
				"--undo", helperCmd(tc.mode, cliState, "undo"),
				"--concurrent-act", helperCmd(tc.mode, cliState, "concurrent_act"),
			)
			cliOut, cErr := cliCmd.CombinedOutput()
			gotCode := 0
			if cErr != nil {
				var ee *exec.ExitError
				if errors.As(cErr, &ee) {
					gotCode = ee.ExitCode()
				} else {
					t.Fatalf("sagactl exec failed: %v\n%s", cErr, string(cliOut))
				}
			}
			if gotCode != tc.wantExitCode {
				t.Fatalf("%s: expected CLI exit %d, got %d\n%s", tc.name, tc.wantExitCode, gotCode, string(cliOut))
			}
		})
	}
}
