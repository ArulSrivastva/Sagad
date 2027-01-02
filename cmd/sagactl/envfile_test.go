package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseEnvFileValid(t *testing.T) {
	tests := []struct {
		name string
		data string
		want []string
	}{
		{
			name: "simple pairs",
			data: "API_KEY=abc123\nREGION=eu-west-1\n",
			want: []string{"API_KEY=abc123", "REGION=eu-west-1"},
		},
		{
			name: "blank lines and comments ignored",
			data: "# comment\n\n  \nKEY=value\n   # indented comment\nOTHER=1\n",
			want: []string{"KEY=value", "OTHER=1"},
		},
		{
			name: "value may contain equals signs",
			data: "TOKEN=a=b=c\n",
			want: []string{"TOKEN=a=b=c"},
		},
		{
			name: "empty value allowed",
			data: "EMPTY=\n",
			want: []string{"EMPTY="},
		},
		{
			name: "surrounding whitespace trimmed",
			data: "  KEY = value  \n",
			want: []string{"KEY=value"},
		},
		{
			name: "duplicate key last value wins",
			data: "KEY=first\nOTHER=1\nKEY=second\n",
			want: []string{"KEY=second", "OTHER=1"},
		},
		{
			name: "crlf line endings",
			data: "KEY=value\r\nOTHER=1\r\n",
			want: []string{"KEY=value", "OTHER=1"},
		},
		{
			name: "empty file",
			data: "# only a comment\n\n",
			want: []string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseEnvFile("test.env", []byte(tt.data))
			if err != nil {
				t.Fatalf("parseEnvFile: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseEnvFileMalformed(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{name: "no equals sign", data: "JUST_A_KEY\n"},
		{name: "empty key", data: "=value\n"},
		{name: "key starts with digit", data: "1KEY=value\n"},
		{name: "key with dash", data: "MY-KEY=value\n"},
		{name: "key with space", data: "MY KEY=value\n"},
		{name: "export prefix not supported", data: "export KEY=value\n"},
		{name: "malformed after valid lines rejects whole file", data: "GOOD=1\nBROKEN LINE\nALSO_GOOD=2\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseEnvFile("test.env", []byte(tt.data))
			if err == nil {
				t.Fatalf("expected error, got entries %q", got)
			}
			if got != nil {
				t.Fatalf("expected no entries on malformed file, got %q", got)
			}
		})
	}
}

func TestParseEnvFileErrorRedactsSecret(t *testing.T) {
	const secret = "super-secret-value-12345"
	_, err := parseEnvFile("prod.env", []byte("GOOD=1\nBROKEN "+secret+"\n"))
	if err == nil {
		t.Fatal("expected error for malformed line")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked secret value: %v", err)
	}
	if !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("error should name the line number, got: %v", err)
	}
}

func TestEnvFileEntriesEnvironmentWins(t *testing.T) {
	entries := []string{"FROM_FILE=file-value", "ALREADY_SET=file-value", "ALSO_FILE=1"}
	lookup := func(key string) (string, bool) {
		if key == "ALREADY_SET" {
			return "real-value", true
		}
		return "", false
	}
	got := envFileEntriesForSubprocess(entries, lookup)
	want := []string{"FROM_FILE=file-value", "ALSO_FILE=1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestLoadEnvFileMissing(t *testing.T) {
	_, err := loadEnvFile(filepath.Join(t.TempDir(), "does-not-exist.env"))
	if err == nil {
		t.Fatal("expected error for missing env file")
	}
	if !strings.Contains(err.Error(), "does-not-exist.env") {
		t.Fatalf("error should name the path, got: %v", err)
	}
}

func TestLoadEnvFileEmptyPath(t *testing.T) {
	got, err := loadEnvFile("")
	if err != nil || got != nil {
		t.Fatalf("empty path: got %q, err %v", got, err)
	}
}

func TestLoadEnvFileFromDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.env")
	if err := os.WriteFile(path, []byte("# comment\nSAGAD_ENVFILE_TEST_TOKEN=from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadEnvFile(path)
	if err != nil {
		t.Fatalf("loadEnvFile: %v", err)
	}
	want := []string{"SAGAD_ENVFILE_TEST_TOKEN=from-file"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
