package verify

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

func TestStarterManifestsAndSuiteLoad(t *testing.T) {
	manifests := []string{
		filepath.Join("..", "..", "..", "compensators", "github", "issue_label_add.yaml"),
		filepath.Join("..", "..", "..", "compensators", "linear", "issue_create.yaml"),
		filepath.Join("..", "..", "..", "compensators", "slack", "message_post.yaml"),
	}
	for _, p := range manifests {
		_, errs := ocs.ValidateFile(p)
		if len(errs) > 0 {
			t.Fatalf("starter manifest %s failed validation: %v", p, errs)
		}
	}

	suitePath := filepath.Join("..", "..", "..", "examples", "verify-suite", "suite.yaml")
	cfg, err := LoadSuite(suitePath)
	if err != nil {
		t.Fatalf("LoadSuite: %v", err)
	}
	if len(cfg.Targets) != 4 {
		t.Fatalf("expected 4 targets in starter suite, got %d", len(cfg.Targets))
	}

	sr := &SuiteReport{
		SuiteName:   cfg.Name,
		GeneratedAt: "2026-12-27T00:00:00Z",
		AllPassed:   true,
		Entries: []SuiteEntryReport{
			{
				Name:         "github.issues.add_label",
				Driver:       "http",
				Verdict:      "PASS",
				ReproCommand: "sagactl verify --manifest compensators/github/issue_label_add.yaml",
				Report: &Report{
					Phases: []PhaseResult{
						{Phase: PhaseHappyPathRoundtrip, Status: StatusPass},
					},
				},
			},
		},
	}
	md := sr.FormatMarkdown()
	if !strings.Contains(md, "| `github.issues.add_label` | `http` | PASS |") {
		t.Fatalf("unexpected suite markdown:\n%s", md)
	}
}
