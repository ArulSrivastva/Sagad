package main

import (
	"strings"
	"testing"
)

func TestVersionString(t *testing.T) {
	got := versionString()
	if !strings.HasPrefix(got, "sagactl ") {
		t.Fatalf("versionString() = %q, want prefix %q", got, "sagactl ")
	}
}
