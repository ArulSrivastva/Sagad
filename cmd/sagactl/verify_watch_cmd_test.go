package main

import (
	"reflect"
	"sort"
	"testing"
)

func TestVerifyWatchArgsDropsWatchFlag(t *testing.T) {
	cmd := newVerifyCmd()
	if err := cmd.Flags().Parse([]string{
		"--probe", "probe-cmd",
		"--act", "act-cmd",
		"--undo", "undo-cmd",
		"--watch-files", "src/*.go",
		"--json",
		"--mcp-env", "A=1",
		"--mcp-env", "B=2",
	}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	got := verifyWatchArgs(cmd)
	sort.Strings(got)
	want := []string{
		"--act=act-cmd",
		"--json=true",
		"--mcp-env=A=1",
		"--mcp-env=B=2",
		"--probe=probe-cmd",
		"--undo=undo-cmd",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
