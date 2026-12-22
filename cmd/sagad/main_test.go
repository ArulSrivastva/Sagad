package main

import (
	"strings"
	"testing"
)

func TestVersionString(t *testing.T) {
	got := versionString()
	if !strings.HasPrefix(got, "sagad ") {
		t.Fatalf("versionString() = %q, want prefix %q", got, "sagad ")
	}
}
