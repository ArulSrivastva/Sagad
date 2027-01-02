package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyRepeatUndoInvalidFlags(t *testing.T) {
	missingDir := t.TempDir()
	missingSuite := filepath.Join(missingDir, "suite.yaml")
	missingChain := filepath.Join(missingDir, "chain.yaml")
	missingManifest := filepath.Join(missingDir, "manifest.yaml")
	missingEnv := filepath.Join(missingDir, "missing.env")

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "zero value",
			args:    []string{"--probe", "true", "--act", "true", "--undo", "true", "--repeat-undo", "0"},
			wantErr: "--repeat-undo must be >= 1",
		},
		{
			name:    "negative value",
			args:    []string{"--probe", "true", "--act", "true", "--undo", "true", "--repeat-undo", "-2"},
			wantErr: "--repeat-undo must be >= 1",
		},
		{
			name:    "non-integer value",
			args:    []string{"--probe", "true", "--act", "true", "--undo", "true", "--repeat-undo", "abc"},
			wantErr: "invalid argument",
		},
		{
			name:    "explicit with suite",
			args:    []string{"--suite", missingSuite, "--repeat-undo", "2"},
			wantErr: "--repeat-undo is not supported with --suite",
		},
		{
			name:    "explicit with chain",
			args:    []string{"--chain", missingChain, "--repeat-undo", "2"},
			wantErr: "--repeat-undo is not supported with --chain",
		},
		{
			name:    "explicit with manifest",
			args:    []string{"--manifest", missingManifest, "--repeat-undo", "2"},
			wantErr: "--repeat-undo is not supported with --manifest",
		},
		{
			name:    "explicit with mcp-url",
			args:    []string{"--mcp-url", "http://127.0.0.1:0/mcp", "--repeat-undo", "2"},
			wantErr: "--repeat-undo is not supported with --mcp-url/--mcp-cmd",
		},
		{
			name:    "explicit with mcp-cmd",
			args:    []string{"--mcp-cmd", "nonexistent-mcp", "--repeat-undo", "2"},
			wantErr: "--repeat-undo is not supported with --mcp-url/--mcp-cmd",
		},
		{
			name:    "explicit without mode",
			args:    []string{"--repeat-undo", "2"},
			wantErr: "--repeat-undo is only supported in script mode",
		},
		{
			name:    "rejected before watch-files",
			args:    []string{"--suite", missingSuite, "--repeat-undo", "2", "--watch-files", "[invalid"},
			wantErr: "--repeat-undo is not supported with --suite",
		},
		{
			name:    "zero rejected before watch-files",
			args:    []string{"--probe", "true", "--act", "true", "--undo", "true", "--repeat-undo", "0", "--watch-files", "[invalid"},
			wantErr: "--repeat-undo must be >= 1",
		},
		{
			name:    "rejected before env-file",
			args:    []string{"--manifest", missingManifest, "--repeat-undo", "2", "--env-file", missingEnv},
			wantErr: "--repeat-undo is not supported with --manifest",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newVerifyCmd()
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			var stdout, stderr bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			cmd.SetArgs(tc.args)

			err := cmd.Execute()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}
