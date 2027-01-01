package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
	"github.com/ArulSrivastva/Sagad/packages/core/sim"
)

// PRCommentMarker uniquely identifies the sticky PR comment updated by Sagad.
const PRCommentMarker = "<!-- sagad-verify-pr-comment -->"

// PRCommentInput holds sections rendered into the sticky GitHub PR comment.
type PRCommentInput struct {
	ReportMarkdown    string
	TrendMarkdown     string
	LeftoversMarkdown string
	WatchMarkdown     string
	UnverifiedActions []string
}

// RenderStickyPRComment formats an idempotent Markdown PR comment prefixed with PRCommentMarker.
func RenderStickyPRComment(in PRCommentInput) string {
	var b strings.Builder
	b.WriteString(PRCommentMarker)
	b.WriteString("\n")
	if strings.TrimSpace(in.ReportMarkdown) != "" {
		b.WriteString(strings.TrimSpace(in.ReportMarkdown))
		b.WriteString("\n\n")
	} else {
		b.WriteString("### Sagad Verify\n\n_No verify report output supplied._\n\n")
	}
	if strings.TrimSpace(in.TrendMarkdown) != "" {
		b.WriteString(strings.TrimSpace(in.TrendMarkdown))
		b.WriteString("\n\n")
	}
	if strings.TrimSpace(in.LeftoversMarkdown) != "" {
		b.WriteString(strings.TrimSpace(in.LeftoversMarkdown))
		b.WriteString("\n\n")
	}
	if strings.TrimSpace(in.WatchMarkdown) != "" {
		b.WriteString(strings.TrimSpace(in.WatchMarkdown))
		b.WriteString("\n\n")
	}
	if len(in.UnverifiedActions) > 0 {
		b.WriteString("### Changed Write Paths Without Verified Undo\n\n")
		for _, item := range in.UnverifiedActions {
			fmt.Fprintf(&b, "- `%s`\n", item)
		}
		b.WriteString("\nRun `sagactl verify --stamp` or add a script-mode check to verify rollback safety before merging.\n")
	}
	return redact.Scrub(strings.TrimSpace(b.String())) + "\n"
}

// ScanUnverifiedChangedActions inspects changed PR files and reports unverified
// OCS write manifests or mutating handler files without matching verified contracts.
func ScanUnverifiedChangedActions(workspaceDir, manifestsDir string, changedFiles []string) []string {
	manifests := map[string]*ocs.Manifest{}
	if manifestsDir != "" {
		mPath := manifestsDir
		if workspaceDir != "" && !filepath.IsAbs(mPath) {
			mPath = filepath.Join(workspaceDir, mPath)
		}
		if loaded, err := sim.LoadManifestDir(mPath); err == nil {
			manifests = loaded
		}
	}

	verifiedTools := map[string]bool{}
	for name, m := range manifests {
		if m.Spec.Reversibility == ocs.ReversibilityReadOnly || ocs.CheckManifestVerified(m) == nil {
			verifiedTools[strings.ToLower(name)] = true
		}
	}

	var flagged []string
	seen := map[string]bool{}
	addFlag := func(msg string) {
		if !seen[msg] {
			seen[msg] = true
			flagged = append(flagged, msg)
		}
	}

	for _, rel := range changedFiles {
		clean := filepath.ToSlash(strings.TrimSpace(rel))
		if clean == "" || isIgnoredScanPath(clean) {
			continue
		}
		full := clean
		if workspaceDir != "" && !filepath.IsAbs(clean) {
			full = filepath.Join(workspaceDir, filepath.FromSlash(clean))
		}

		// 1. Check changed OCS manifest files directly.
		if strings.HasSuffix(clean, ".yaml") || strings.HasSuffix(clean, ".yml") {
			if m, errs := ocs.ValidateFile(full); len(errs) == 0 && m != nil && m.Spec.Reversibility != ocs.ReversibilityReadOnly {
				if err := ocs.CheckManifestVerified(m); err != nil {
					addFlag(fmt.Sprintf("%s (%s: unverified write manifest)", clean, m.Metadata.Name))
				}
			}
			continue
		}

		// 2. Scan code files for mutating client calls that lack a verified manifest mention.
		root, err := os.OpenRoot(filepath.Dir(filepath.Clean(full)))
		if err != nil {
			continue
		}
		raw, readErr := root.ReadFile(filepath.Base(full))
		_ = root.Close()
		if readErr != nil {
			continue
		}
		content := string(raw)
		if !containsMutatingHint(content) {
			continue
		}
		matchedVerified := false
		lowerContent := strings.ToLower(content)
		for tool := range verifiedTools {
			if strings.Contains(lowerContent, tool) {
				matchedVerified = true
				break
			}
		}
		if !matchedVerified {
			addFlag(clean + " (contains mutating calls without verified OCS manifest)")
		}
	}
	return flagged
}

func isIgnoredScanPath(slashPath string) bool {
	lower := strings.ToLower(slashPath)
	return strings.HasSuffix(lower, "_test.go") ||
		strings.Contains(lower, "/tests/") ||
		strings.HasPrefix(lower, "docs/") ||
		strings.HasPrefix(lower, ".github/") ||
		strings.HasSuffix(lower, ".md")
}

func containsMutatingHint(src string) bool {
	lower := strings.ToLower(src)
	for _, pat := range []string{
		"http.post(",
		"http.methodpost",
		"http.methodput",
		"http.methodpatch",
		"http.methoddelete",
		"requests.post(",
		"requests.delete(",
		"requests.put(",
		"httpx.post(",
		".execute(",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// UpsertGitHubPRComment creates or updates the sticky PRCommentMarker comment on GitHub.
func UpsertGitHubPRComment(ctx context.Context, apiBaseURL, repo string, prNumber int, token, body string) error {
	if strings.TrimSpace(repo) == "" || prNumber <= 0 {
		return fmt.Errorf("verify: repo (%q) and positive pr number (%d) are required", repo, prNumber)
	}
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("verify: github token is required to post PR comment")
	}
	base := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/")
	if base == "" {
		base = "https://api.github.com"
	}
	scrubbedBody := redact.Scrub(body)
	client := &http.Client{Timeout: 15 * time.Second}

	listURL := fmt.Sprintf("%s/repos/%s/issues/%d/comments?per_page=100", base, repo, prNumber)
	existingID, err := findStickyPRCommentID(ctx, client, listURL, token)
	if err != nil {
		return err
	}

	payload, _ := json.Marshal(map[string]string{"body": scrubbedBody})
	method := http.MethodPost
	targetURL := fmt.Sprintf("%s/repos/%s/issues/%d/comments", base, repo, prNumber)
	if existingID > 0 {
		method = http.MethodPatch
		targetURL = fmt.Sprintf("%s/repos/%s/issues/comments/%d", base, repo, existingID)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("verify: build PR comment request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("verify: submit PR comment: %s", redact.Scrub(err.Error(), token))
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("verify: GitHub PR comment HTTP %d: %s", resp.StatusCode, redact.Scrub(string(respBody), token))
	}
	return nil
}

func findStickyPRCommentID(ctx context.Context, client *http.Client, listURL, token string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("verify: list PR comments: %s", redact.Scrub(err.Error(), token))
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("verify: list PR comments HTTP %d: %s", resp.StatusCode, redact.Scrub(string(raw), token))
	}
	var comments []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(raw, &comments); err != nil {
		return 0, fmt.Errorf("verify: parse PR comments: %w", err)
	}
	for _, c := range comments {
		if strings.Contains(c.Body, PRCommentMarker) {
			return c.ID, nil
		}
	}
	return 0, nil
}
