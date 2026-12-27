package verify_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func TestVerifyGitHubLabelLive(t *testing.T) {
	token := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	repo := strings.TrimSpace(os.Getenv("SAGAD_GITHUB_SANDBOX_REPO"))
	if repo == "" {
		repo = strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY"))
	}
	if token == "" || repo == "" {
		t.Skip("GITHUB_TOKEN or SAGAD_GITHUB_SANDBOX_REPO/GITHUB_REPOSITORY not set")
	}

	labelName := fmt.Sprintf("sagad-verify-%d", time.Now().UnixNano())
	t.Logf("Testing ephemeral GitHub label %q on %s", labelName, repo)

	client := &http.Client{Timeout: 10 * time.Second}
	deleteLabel := func() {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodDelete,
			fmt.Sprintf("https://api.github.com/repos/%s/labels/%s", repo, labelName), nil)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Logf("Cleanup DELETE label %s -> HTTP %d", labelName, resp.StatusCode)
		}
	}
	t.Cleanup(deleteLabel)

	scriptDir := t.TempDir()
	probeScript := filepath.Join(scriptDir, "probe.sh")
	actScript := filepath.Join(scriptDir, "act.sh")
	undoScript := filepath.Join(scriptDir, "undo.sh")

	probeBody := fmt.Sprintf(`#!/usr/bin/env sh
set -eu
CODE=$(curl -sS -o /tmp/gh_lbl_body.json -w "%%{http_code}" \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Accept: application/vnd.github+json" \
  "https://api.github.com/repos/%s/labels/%s")
if [ "$CODE" = "404" ]; then
  echo '{"exists":false}'
elif [ "$CODE" = "200" ]; then
  python3 -c 'import json; d=json.load(open("/tmp/gh_lbl_body.json")); print(json.dumps({"exists":True,"color":d.get("color",""),"description":d.get("description","")}, sort_keys=True))'
else
  echo "unexpected probe HTTP $CODE" >&2
  exit 1
fi
`, repo, labelName)

	actBody := fmt.Sprintf(`#!/usr/bin/env sh
set -eu
CODE=$(curl -sS -o /tmp/gh_act_body.json -w "%%{http_code}" \
  -X POST \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Accept: application/vnd.github+json" \
  -H "Content-Type: application/json" \
  -d '{"name":"%s","color":"0e8a16","description":"sagad ephemeral verify label"}' \
  "https://api.github.com/repos/%s/labels")
if [ "$CODE" = "201" ] || [ "$CODE" = "422" ]; then
  exit 0
fi
cat /tmp/gh_act_body.json >&2
exit 1
`, labelName, repo)

	undoBody := fmt.Sprintf(`#!/usr/bin/env sh
set -eu
CODE=$(curl -sS -o /dev/null -w "%%{http_code}" \
  -X DELETE \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Accept: application/vnd.github+json" \
  "https://api.github.com/repos/%s/labels/%s")
if [ "$CODE" = "204" ] || [ "$CODE" = "404" ]; then
  exit 0
fi
echo "unexpected undo HTTP $CODE" >&2
exit 1
`, repo, labelName)

	for p, body := range map[string]string{
		probeScript: probeBody,
		actScript:   actBody,
		undoScript:  undoBody,
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	start := time.Now()
	report, err := verify.Run(context.Background(), verify.Options{
		Mode:     verify.ModeScript,
		ProbeCmd: "sh " + probeScript,
		ActCmd:   "sh " + actScript,
		UndoCmd:  "sh " + undoScript,
		SettleMs: 300,
		Timeout:  15 * time.Second,
	})
	if err != nil {
		t.Fatalf("GitHub live verify failed: %v", err)
	}
	t.Logf("GitHub live verify completed in %s for %s (%s):\n%s",
		time.Since(start).Round(time.Millisecond), labelName, repo, report.FormatTable())
	if !report.AllPassed {
		t.Fatalf("expected GitHub live verify AllPassed=true, got passed=%d failed=%d", report.Passed, report.Failed)
	}
}
