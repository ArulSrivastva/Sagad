package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVerifyConcurrencyFlagValidation(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"verify", "--suite", "s.yaml", "--concurrency", "0"}, "--concurrency must be >= 1"},
		{[]string{"verify", "--manifest", "m.yaml", "--concurrency", "2"}, "--concurrency requires --suite"},
	} {
		var out, errOut bytes.Buffer
		if code := run(tc.args, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), tc.want) {
			t.Fatalf("%v: code=%d stderr=%q", tc.args, code, errOut.String())
		}
	}
}
