package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVerifyCassetteFlagValidation(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"verify", "--record", "a", "--replay", "b"}, "mutually exclusive"},
		{[]string{"verify", "--suite", "s.yaml", "--record", "a"}, "cannot be combined"},
		{[]string{"verify", "--manifest", "m.yaml", "--replay", "a", "--runs", "2"}, "cannot be combined"},
		{[]string{"verify", "--manifest", "m.yaml", "--replay", "a", "--stamp"}, "needs a live target"},
	} {
		var out, errOut bytes.Buffer
		if code := run(tc.args, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), tc.want) {
			t.Fatalf("%v: code=%d stderr=%q", tc.args, code, errOut.String())
		}
	}
}
