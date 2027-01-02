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
	for _, sub := range []string{"install", "uninstall", "snapshot", "record", "check"} {
		if !strings.Contains(helpOut.String(), sub) {
			t.Fatalf("missing subcommand %q in writes --help:\n%s", sub, helpOut.String())
		}
	}
}
