package verify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStagingPairingKitTemplates(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "examples", "staging-pairing-kit", "templates")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read pairing kit templates dir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected shell templates in examples/staging-pairing-kit/templates")
	}

	bashPath, bashErr := exec.LookPath("bash")
	useBash := bashErr == nil && !strings.Contains(strings.ToLower(bashPath), `\system32\bash.exe`)

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sh") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		//nolint:gosec // reads checked-in template scripts inside repo
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		text := string(raw)
		if !strings.HasPrefix(text, "#!/usr/bin/env bash") {
			t.Errorf("%s missing #!/usr/bin/env bash shebang", e.Name())
		}
		if !strings.Contains(text, "set -euo pipefail") {
			t.Errorf("%s missing strict set -euo pipefail", e.Name())
		}
		// Ensure no obvious hardcoded credentials or tokens.
		for _, forbidden := range []string{"sk_live_", "sk_test_", "ghp_", "postgres://user:pass", "password="} {
			if strings.Contains(strings.ToLower(text), strings.ToLower(forbidden)) {
				t.Errorf("%s contains suspicious hardcoded secret pattern %q", e.Name(), forbidden)
			}
		}
		if useBash {
			//nolint:gosec // bash -n syntax check on checked-in template script
			cmd := exec.CommandContext(context.Background(), bashPath, "-n", p)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("bash -n %s failed: %v\n%s", e.Name(), err, string(out))
			}
		}
	}
}
