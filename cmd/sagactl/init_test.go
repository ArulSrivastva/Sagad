package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func runInit(args ...string) (string, error) {
	var out bytes.Buffer
	root := newRootCmd(&out, &out)
	root.SetArgs(append([]string{"init"}, args...))
	err := root.Execute()
	return out.String(), err
}

func TestInitGeneratesScripts(t *testing.T) {
	for _, template := range []string{"http", "postgres"} {
		t.Run(template, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "nested", "scripts")
			out, err := runInit("--template", template, "--dir", dir)
			if err != nil {
				t.Fatalf("init: %v\n%s", err, out)
			}
			for _, name := range starterScripts {
				p := filepath.Join(dir, name)
				info, err := os.Stat(p)
				if err != nil {
					t.Fatalf("stat %s: %v", name, err)
				}
				body, err := os.ReadFile(filepath.Clean(p))
				if err != nil {
					t.Fatalf("read %s: %v", name, err)
				}
				if !bytes.HasPrefix(body, []byte("#!/usr/bin/env bash\n")) || bytes.Contains(body, []byte("\r")) {
					t.Errorf("%s: bad shebang or CRLF line endings", name)
				}
				if runtime.GOOS == "windows" {
					continue
				}
				if info.Mode().Perm() != 0o750 {
					t.Errorf("%s: mode = %o, want 750", name, info.Mode().Perm())
				}
				if msg, err := exec.Command("bash", "-n", p).CombinedOutput(); err != nil { //nolint:gosec // G204: test path
					t.Errorf("bash -n %s: %v\n%s", name, err, msg)
				}
			}
		})
	}
}

func TestInitOverwriteProtection(t *testing.T) {
	tests := []struct {
		name     string
		existing string
		force    bool
		wantErr  bool
	}{
		{name: "first file exists", existing: "probe.sh", wantErr: true},
		{name: "last file exists", existing: "reset.sh", wantErr: true},
		{name: "force overwrites", existing: "act.sh", force: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, tc.existing)
			if err := os.WriteFile(p, []byte("mine\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"--dir", dir}
			if tc.force {
				args = append(args, "--force")
			}
			_, err := runInit(args...)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			body, err := os.ReadFile(filepath.Clean(p))
			if err != nil {
				t.Fatal(err)
			}
			if kept := string(body) == "mine\n"; kept != tc.wantErr {
				t.Errorf("file kept = %v, want %v", kept, tc.wantErr)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			want := len(starterScripts)
			if tc.wantErr {
				want = 1 // nothing else may be written on conflict
			}
			if len(entries) != want {
				t.Errorf("files = %d, want %d", len(entries), want)
			}
		})
	}
}

func TestInitForceDoesNotWriteThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "act.sh")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := runInit("--dir", dir, "--force"); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Clean(outside))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "mine\n" {
		t.Errorf("symlink target was modified: %q", body)
	}
}

func TestInitRejectsUnknownTemplate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	_, err := runInit("--template", "mysql", "--dir", dir)
	if err == nil || !strings.Contains(err.Error(), "unknown --template") {
		t.Fatalf("err = %v", err)
	}
	if _, statErr := os.Stat(dir); statErr == nil {
		t.Error("directory must not be created for a bad template")
	}
}

// The generated HTTP scripts must pass the verifier against an API that
// implements the documented contract.
func TestInitHTTPScriptsPassVerify(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX shell")
	}
	for _, bin := range []string{"bash", "curl"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed", bin)
		}
	}

	var mu sync.Mutex
	balance := map[string]int64{"t1": 10000, "c1": 50000}
	applied := map[string]int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		switch {
		case r.Method == http.MethodGet && len(parts) == 2:
			_ = json.NewEncoder(w).Encode(map[string]int64{"balance": balance[parts[1]]})
		case r.Method == http.MethodPost && len(parts) == 3:
			var in struct {
				Amount int64 `json:"amount"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			key := r.Header.Get("Idempotency-Key")
			if _, seen := applied[key]; !seen {
				applied[key] = in.Amount
				balance[parts[1]] += in.Amount
			}
		case r.Method == http.MethodDelete && len(parts) == 2:
			balance["t1"] -= applied[parts[1]]
			if _, ok := applied[parts[1]]; ok {
				applied[parts[1]] = 0
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	if _, err := runInit("--dir", dir); err != nil {
		t.Fatal(err)
	}
	script := func(name string) string { return "'" + filepath.Join(dir, name) + "'" }
	report, err := verify.Run(context.Background(), verify.Options{
		Mode:            verify.ModeScript,
		ProbeCmd:        script("probe.sh"),
		ControlProbeCmd: script("control_probe.sh"),
		ActCmd:          script("act.sh"),
		UndoCmd:         script("undo.sh"),
		ExtraEnv: []string{
			"STAGING_API_URL=" + srv.URL, "STAGING_API_TOKEN=test-token",
			"TARGET_ID=t1", "CANARY_ID=c1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.AllPassed {
		for _, p := range report.Phases {
			t.Logf("%s %s %s", p.Phase, p.Status, p.Detail)
		}
		t.Fatal("verify failed for generated scripts")
	}
}
