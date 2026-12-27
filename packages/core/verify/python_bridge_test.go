package verify_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCompiledSagactlVerifyPythonUndoableBridge(t *testing.T) {
	tmp := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	sagactlBin := filepath.Join(tmp, "sagactl"+ext)
	rootDir := filepath.Join("..", "..", "..")
	if out, err := exec.CommandContext(context.Background(), "go", "build", "-o", sagactlBin, filepath.Join(rootDir, "cmd", "sagactl")).CombinedOutput(); err != nil {
		t.Fatalf("build sagactl failed: %v\n%s", err, string(out))
	}

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	pySDK := filepath.Join(absRoot, "sdks", "python", "src")
	stateHonest := filepath.Join(tmp, "honest_state.json")
	stateLying := filepath.Join(tmp, "lying_state.json")

	modFile := filepath.Join(tmp, "demo_py_targets.py")
	modCode := `import json, os, sagad

def _read(path):
    if not os.path.exists(path):
        return {"balance": 0, "applied": [], "undone": []}
    return json.load(open(path))

def _write(path, data):
    json.dump(data, open(path, "w"))

def probe_state(path: str):
    d = _read(path)
    return {"balance": d["balance"]}

def honest_revert(path: str, amount: int, call_key: str = ""):
    d = _read(path)
    if call_key and call_key in d["undone"]:
        return
    d["balance"] -= amount
    if call_key:
        d["undone"].append(call_key)
    _write(path, d)

@sagad.undoable(revert=honest_revert, probe=probe_state)
def honest_grant(path: str, amount: int, call_key: str = ""):
    d = _read(path)
    if call_key and call_key in d["applied"]:
        return d["balance"]
    d["balance"] += amount
    if call_key:
        d["applied"].append(call_key)
    _write(path, d)
    return d["balance"]

def lying_noop_revert(path: str, amount: int, call_key: str = ""):
    return None

@sagad.undoable(revert=lying_noop_revert, probe=probe_state)
def lying_grant(path: str, amount: int, call_key: str = ""):
    d = _read(path)
    d["balance"] += amount
    _write(path, d)
    return d["balance"]
`
	if err := os.WriteFile(modFile, []byte(modCode), 0o600); err != nil {
		t.Fatal(err)
	}

	env := append(os.Environ(), "PYTHONPATH="+pySDK+string(os.PathListSeparator)+tmp)

	// 1. Honest Python @undoable function exits 0.
	honestArgs := formatArgsJSON(t, stateHonest)
	cmd1 := exec.CommandContext(context.Background(), sagactlBin, "verify",
		"--probe", fmt.Sprintf("python -m sagad.verify demo_py_targets:honest_grant --mode probe --args-json %s", honestArgs),
		"--act", fmt.Sprintf("python -m sagad.verify demo_py_targets:honest_grant --mode act --args-json %s", honestArgs),
		"--undo", fmt.Sprintf("python -m sagad.verify demo_py_targets:honest_grant --mode undo --args-json %s", honestArgs),
	)
	cmd1.Env = env
	var out1 bytes.Buffer
	cmd1.Stdout = &out1
	cmd1.Stderr = &out1
	if err := cmd1.Run(); err != nil {
		t.Fatalf("expected honest python @undoable to exit 0, got %v\noutput:\n%s", err, out1.String())
	}

	// 2. Lying no-op Python @undoable function exits 2.
	lyingArgs := formatArgsJSON(t, stateLying)
	cmd2 := exec.CommandContext(context.Background(), sagactlBin, "verify",
		"--probe", fmt.Sprintf("python -m sagad.verify demo_py_targets:lying_grant --mode probe --args-json %s", lyingArgs),
		"--act", fmt.Sprintf("python -m sagad.verify demo_py_targets:lying_grant --mode act --args-json %s", lyingArgs),
		"--undo", fmt.Sprintf("python -m sagad.verify demo_py_targets:lying_grant --mode undo --args-json %s", lyingArgs),
	)
	cmd2.Env = env
	var out2 bytes.Buffer
	cmd2.Stdout = &out2
	cmd2.Stderr = &out2
	err = cmd2.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("expected lying python @undoable to fail with exit code 2, got err=%v\noutput:\n%s", err, out2.String())
	}
	if !strings.Contains(out2.String(), "HAPPY_PATH_ROUNDTRIP") {
		t.Fatalf("expected HAPPY_PATH_ROUNDTRIP failure in output:\n%s", out2.String())
	}
}

func formatArgsJSON(t *testing.T, statePath string) string {
	t.Helper()
	raw := fmt.Sprintf(`{"path":%q,"amount":500}`, filepath.ToSlash(statePath))
	if runtime.GOOS == "windows" {
		argsFile := filepath.Join(t.TempDir(), "args.json")
		if err := os.WriteFile(argsFile, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		return "@" + filepath.ToSlash(argsFile)
	}
	return "'" + raw + "'"
}
