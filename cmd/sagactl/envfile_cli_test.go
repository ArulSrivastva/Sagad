package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeEnvFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVerifyEnvFileMalformedExitsOne(t *testing.T) {
	const secret = "super-secret-value-12345"
	path := writeEnvFile(t, "GOOD=1\nBROKEN "+secret+"\n")
	var stdout, stderr bytes.Buffer
	code := run([]string{"verify", "--env-file", path, "--probe", "true", "--act", "true", "--undo", "true"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	if strings.Contains(stderr.String(), secret) || strings.Contains(stdout.String(), secret) {
		t.Fatalf("secret leaked into output: stdout=%s stderr=%s", stdout.String(), stderr.String())
	}
}

func TestScoreEnvFileMalformedExitsOne(t *testing.T) {
	const secret = "super-secret-value-12345"
	path := writeEnvFile(t, "BROKEN "+secret+"\n")
	var stdout, stderr bytes.Buffer
	code := run([]string{"score", "--env-file", path, "--probe", "true", "--task", "true"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	if strings.Contains(stderr.String(), secret) || strings.Contains(stdout.String(), secret) {
		t.Fatalf("secret leaked into output: stdout=%s stderr=%s", stdout.String(), stderr.String())
	}
}

func TestScoreEnvFileReachesSubprocess(t *testing.T) {
	pyBin := "python3"
	if _, err := exec.LookPath(pyBin); err != nil {
		pyBin = "python"
		if _, err := exec.LookPath(pyBin); err != nil {
			t.Skip("python not available")
		}
	}
	path := writeEnvFile(t, "SAGAD_ENVFILE_TEST_TOKEN=from-file\n")
	marker := filepath.Join(t.TempDir(), "seen.txt")
	probe := pyBin + ` -c "import json; print(json.dumps({'x': 1}))"`
	task := pyBin + ` -c "import os; open('` + marker + `', 'w').write('yes' if os.environ.get('SAGAD_ENVFILE_TEST_TOKEN') == 'from-file' else 'no')"`
	var stdout, stderr bytes.Buffer
	code := run([]string{"score", "--env-file", path, "--probe", probe, "--task", task}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	root, err := os.OpenRoot(filepath.Dir(marker))
	if err != nil {
		t.Fatal(err)
	}
	seen, err := root.ReadFile(filepath.Base(marker))
	_ = root.Close()
	if err != nil || string(seen) != "yes" {
		t.Fatalf("subprocess did not receive env-file value (marker=%q err=%v)", seen, err)
	}
	if strings.Contains(stdout.String(), "from-file") {
		t.Fatalf("env value printed in score output: %s", stdout.String())
	}
}
