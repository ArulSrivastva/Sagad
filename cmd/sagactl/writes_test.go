package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestWritesCommandRefusesWithoutDisposableAndRegistersSubcommands(t *testing.T) {
	var out, stderr bytes.Buffer
	code := run([]string{"writes", "install", "--dsn", "postgres://invalid"}, &out, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "--disposable") {
		t.Fatalf("expected refusal without --disposable, code=%d stderr=%q", code, stderr.String())
	}

	var helpOut, helpErr bytes.Buffer
	if code := run([]string{"writes", "--help"}, &helpOut, &helpErr); code != 0 {
		t.Fatalf("writes --help failed: code=%d stderr=%q", code, helpErr.String())
	}
	for _, sub := range []string{"install", "uninstall", "snapshot", "record", "check", "review"} {
		if !strings.Contains(helpOut.String(), sub) {
			t.Fatalf("missing subcommand %q in writes --help:\n%s", sub, helpOut.String())
		}
	}

	var ciOut, ciErr bytes.Buffer
	if code := run([]string{"writes", "review", "--dir", t.TempDir(), "--ci"}, &ciOut, &ciErr); code == 0 || !strings.Contains(ciErr.String(), "CI mode") {
		t.Fatalf("expected writes review --ci to fail closed, code=%d stderr=%q", code, ciErr.String())
	}
}
