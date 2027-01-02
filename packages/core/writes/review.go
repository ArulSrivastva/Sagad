package writes

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// ErrReviewBlockedInCI signals that baseline promotion/mutation is forbidden in CI.
var ErrReviewBlockedInCI = errors.New("writes: baseline review/mutation is blocked in CI mode (strict read-only)")

// PendingBaseline pairs an approved baseline path with its pending candidate file.
type PendingBaseline struct {
	BaselinePath string   `json:"baseline_path"`
	PendingPath  string   `json:"pending_path"`
	Candidate    Baseline `json:"candidate"`
}

// ReviewSummary summarizes actions taken during `sagactl writes review`.
type ReviewSummary struct {
	Accepted []string `json:"accepted,omitempty"`
	Rejected []string `json:"rejected,omitempty"`
	Skipped  []string `json:"skipped,omitempty"`
}

// IsCI reports whether strict read-only CI mode is active.
func IsCI(ciFlag bool) bool {
	if ciFlag {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(os.Getenv("CI")))
	return v == "true" || v == "1"
}

// PendingPathFor returns the sibling `.new.json` path for a baseline file.
func PendingPathFor(baselinePath string) string {
	clean := filepath.Clean(baselinePath)
	if strings.HasSuffix(clean, ".new.json") {
		return clean
	}
	if strings.HasSuffix(clean, ".json") {
		return strings.TrimSuffix(clean, ".json") + ".new.json"
	}
	return clean + ".new.json"
}

// BaselinePathFromPending maps a `.new.json` file back to its committed baseline path.
func BaselinePathFromPending(pendingPath string) string {
	clean := filepath.Clean(pendingPath)
	if strings.HasSuffix(clean, ".new.json") {
		return strings.TrimSuffix(clean, ".new.json") + ".json"
	}
	return clean
}

// ScrubBaseline returns a copy of b with all string values scrubbed via packages/core/redact.
func ScrubBaseline(b Baseline) Baseline {
	out := b
	out.Name = redact.Scrub(b.Name)
	out.Writes = make([]NormalizedWrite, len(b.Writes))
	for i, w := range b.Writes {
		out.Writes[i] = NormalizedWrite{
			Table:  redact.Scrub(w.Table),
			Op:     redact.Scrub(w.Op),
			PK:     scrubAnyMap(w.PK),
			OldRow: scrubAnyMap(w.OldRow),
			NewRow: scrubAnyMap(w.NewRow),
		}
	}
	return out
}

func scrubAnyMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = scrubAnyVal(v)
	}
	return out
}

func scrubAnyVal(v any) any {
	switch x := v.(type) {
	case string:
		return redact.Scrub(x)
	case map[string]any:
		return scrubAnyMap(x)
	case []any:
		arr := make([]any, len(x))
		for i, e := range x {
			arr[i] = scrubAnyVal(e)
		}
		return arr
	default:
		return v
	}
}

// SavePendingBaseline scrubs candidate secrets and writes `<name>.new.json`
// without touching the committed baseline file.
func SavePendingBaseline(baselinePath string, candidate Baseline) (string, error) {
	pending := PendingPathFor(baselinePath)
	clean := ScrubBaseline(candidate)
	if err := SaveBaseline(pending, clean); err != nil {
		return "", err
	}
	return pending, nil
}

// ReviewInteractive steps through every pending `*.new.json` file under dir,
// prompting for `a` (accept), `r` (reject), or `s` (skip). Refuses to run when ciMode is true.
func ReviewInteractive(dir string, in io.Reader, out io.Writer, ciMode bool) (ReviewSummary, error) {
	if IsCI(ciMode) {
		return ReviewSummary{}, ErrReviewBlockedInCI
	}
	cleanDir := filepath.Clean(dir)
	var pendingFiles []string
	err := filepath.WalkDir(cleanDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".new.json") {
			pendingFiles = append(pendingFiles, path)
		}
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ReviewSummary{}, fmt.Errorf("writes review: scan %s: %w", cleanDir, err)
	}
	sort.Strings(pendingFiles)

	var summary ReviewSummary
	if len(pendingFiles) == 0 {
		_, _ = fmt.Fprintf(out, "No pending baselines (*.new.json) found in %s\n", cleanDir)
		return summary, nil
	}

	reader := bufio.NewReader(in)
	for _, pPath := range pendingFiles {
		cand, err := LoadBaseline(pPath)
		if err != nil {
			return summary, err
		}
		bPath := BaselinePathFromPending(pPath)
		base, baseErr := LoadBaseline(bPath)

		_, _ = fmt.Fprintf(out, "\nPending baseline: %s (target: %s)\n", pPath, bPath)
		if baseErr == nil {
			diff := Compare(base, cand.Writes, false, "")
			_, _ = fmt.Fprint(out, diff.FormatText())
		} else {
			raw, _ := json.MarshalIndent(cand.Summary, "", "  ")
			_, _ = fmt.Fprintf(out, "New baseline summary: %s\n", string(raw))
		}
		_, _ = fmt.Fprint(out, "Action [a=accept, r=reject, s=skip]: ")

		line, readErr := reader.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return summary, readErr
		}
		choice := strings.ToLower(strings.TrimSpace(line))
		switch choice {
		case "a", "accept":
			if err := SaveBaseline(bPath, ScrubBaseline(cand)); err != nil {
				return summary, err
			}
			if err := os.Remove(pPath); err != nil {
				return summary, fmt.Errorf("writes review: remove %s: %w", pPath, err)
			}
			_, _ = fmt.Fprintf(out, "Accepted -> %s\n", bPath)
			summary.Accepted = append(summary.Accepted, bPath)
		case "r", "reject":
			if err := os.Remove(pPath); err != nil {
				return summary, fmt.Errorf("writes review: remove %s: %w", pPath, err)
			}
			_, _ = fmt.Fprintf(out, "Rejected and deleted %s\n", pPath)
			summary.Rejected = append(summary.Rejected, pPath)
		default:
			_, _ = fmt.Fprintf(out, "Skipped %s\n", pPath)
			summary.Skipped = append(summary.Skipped, pPath)
		}
	}
	return summary, nil
}

// FindUnreferencedBaselines scans searchDirs for references to each baseline's filename
// or scenario name and returns stale baseline paths not referenced anywhere.
func FindUnreferencedBaselines(baselinesDir string, searchDirs []string) ([]string, error) {
	cleanBase := filepath.Clean(baselinesDir)
	var baselines []string
	err := filepath.WalkDir(cleanBase, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".json") && !strings.HasSuffix(d.Name(), ".new.json") {
			baselines = append(baselines, path)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("writes review: scan baselines %s: %w", cleanBase, err)
	}
	if len(baselines) == 0 {
		return nil, nil
	}

	var corpus strings.Builder
	for _, sDir := range searchDirs {
		absSearch, _ := filepath.Abs(filepath.Clean(sDir))
		_ = filepath.WalkDir(absSearch, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return nil
			}
			if strings.HasSuffix(d.Name(), ".json") && strings.Contains(filepath.Clean(path), cleanBase) {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			switch ext {
			case ".go", ".py", ".ts", ".js", ".yaml", ".yml", ".sh", ".md":
				//nolint:gosec // scans repository text files for baseline references
				if raw, rErr := os.ReadFile(path); rErr == nil {
					corpus.Write(raw)
					corpus.WriteByte('\n')
				}
			}
			return nil
		})
	}
	text := corpus.String()

	var unref []string
	for _, bPath := range baselines {
		baseName := filepath.Base(bPath)
		stem := strings.TrimSuffix(strings.TrimSuffix(baseName, ".baseline.json"), ".json")
		if !strings.Contains(text, baseName) && !strings.Contains(text, stem) {
			unref = append(unref, bPath)
		}
	}
	sort.Strings(unref)
	return unref, nil
}
