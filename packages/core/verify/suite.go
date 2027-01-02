package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"gopkg.in/yaml.v3"
)

// SuiteConfig defines a multi-API verification suite loaded from YAML.
type SuiteConfig struct {
	Name    string       `yaml:"name" json:"name"`
	Targets []SuiteEntry `yaml:"targets" json:"targets"`
}

// SuiteEntry describes one OCS manifest or standalone MCP tool pair in a suite.
type SuiteEntry struct {
	Name             string         `yaml:"name" json:"name"`
	Driver           string         `yaml:"driver,omitempty" json:"driver,omitempty"`
	Manifest         string         `yaml:"manifest,omitempty" json:"manifest,omitempty"`
	Input            map[string]any `yaml:"input,omitempty" json:"input,omitempty"`
	InputFile        string         `yaml:"inputFile,omitempty" json:"input_file,omitempty"`
	TargetURL        string         `yaml:"targetUrl,omitempty" json:"target_url,omitempty"`
	TargetURLEnv     string         `yaml:"targetUrlEnv,omitempty" json:"target_url_env,omitempty"`
	PostgresDSNEnv   string         `yaml:"postgresDsnEnv,omitempty" json:"postgres_dsn_env,omitempty"`
	StripeTestKeyEnv string         `yaml:"stripeTestKeyEnv,omitempty" json:"stripe_test_key_env,omitempty"`
	MCPURL           string         `yaml:"mcpUrl,omitempty" json:"mcp_url,omitempty"`
	ActionTool       string         `yaml:"actionTool,omitempty" json:"action_tool,omitempty"`
	UndoTool         string         `yaml:"undoTool,omitempty" json:"undo_tool,omitempty"`
	ProbeTool        string         `yaml:"probeTool,omitempty" json:"probe_tool,omitempty"`
	KnownCaveats     []string       `yaml:"knownCaveats,omitempty" json:"known_caveats,omitempty"`
}

// SuiteEntryReport captures one target's verification report plus reproduction metadata.
type SuiteEntryReport struct {
	Name         string   `json:"name"`
	Driver       string   `json:"driver"`
	Verdict      string   `json:"verdict"`
	KnownCaveats []string `json:"known_caveats,omitempty"`
	ReproCommand string   `json:"repro_command"`
	Error        string   `json:"error,omitempty"`
	Report       *Report  `json:"report,omitempty"`
}

// SuiteReport aggregates results across all targets in a suite run.
type SuiteReport struct {
	SuiteName   string             `json:"suite_name"`
	GeneratedAt string             `json:"generated_at"`
	Entries     []SuiteEntryReport `json:"entries"`
	AllPassed   bool               `json:"all_passed"`
}

// LoadSuite reads and parses a SuiteConfig YAML file.
func LoadSuite(path string) (*SuiteConfig, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("verify: open suite dir: %w", err)
	}
	raw, readErr := root.ReadFile(filepath.Base(clean))
	_ = root.Close()
	if readErr != nil {
		return nil, fmt.Errorf("verify: read suite file %s: %w", path, readErr)
	}
	var cfg SuiteConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("verify: parse suite file %s: %w", path, err)
	}
	if len(cfg.Targets) == 0 {
		return nil, fmt.Errorf("verify: suite %s has zero targets", path)
	}
	return &cfg, nil
}

// SuiteRunOptions configures optional runtime overrides when running a suite.
type SuiteRunOptions struct {
	FilterPhases []PhaseName
	SkipPhases   []PhaseName
	// Concurrency is the number of targets in flight; zero means one.
	Concurrency int
}

// RunSuite executes every entry in a SuiteConfig YAML file and returns the aggregated report.
func RunSuite(ctx context.Context, suitePath string, baseDir string) (*SuiteReport, error) {
	return RunSuiteWithOptions(ctx, suitePath, baseDir, SuiteRunOptions{})
}

// RunSuiteConcurrent is RunSuite with up to concurrency targets in flight.
func RunSuiteConcurrent(ctx context.Context, suitePath string, baseDir string, concurrency int) (*SuiteReport, error) {
	if concurrency < 1 {
		return nil, fmt.Errorf("verify: concurrency must be >= 1, got %d", concurrency)
	}
	return RunSuiteWithOptions(ctx, suitePath, baseDir, SuiteRunOptions{Concurrency: concurrency})
}

// RunSuiteWithOptions executes every entry in a SuiteConfig YAML file with optional
// phase filtering and returns the aggregated report.
//
// Entries are reported in suite file order whatever order they finish in. Each
// target gets its own SQLite ledger, but targets that write to the same sandbox
// records can still see each other. If ctx is cancelled, no further target is
// started, the workers are waited for, and ctx.Err() is returned.
func RunSuiteWithOptions(ctx context.Context, suitePath string, baseDir string, runOpts SuiteRunOptions) (*SuiteReport, error) {
	if _, err := NewPhaseFilter(runOpts.FilterPhases, runOpts.SkipPhases); err != nil {
		return nil, err
	}
	concurrency := max(runOpts.Concurrency, 1)
	cfg, err := LoadSuite(suitePath)
	if err != nil {
		return nil, err
	}
	if baseDir == "" {
		baseDir = filepath.Dir(filepath.Clean(suitePath))
	}
	sr := &SuiteReport{
		SuiteName:   cfg.Name,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		AllPassed:   true,
	}
	if sr.SuiteName == "" {
		sr.SuiteName = filepath.Base(suitePath)
	}

	entries := make([]SuiteEntryReport, len(cfg.Targets))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(concurrency, len(cfg.Targets)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() == nil {
					entries[i] = runSuiteEntry(ctx, baseDir, cfg.Targets[i], runOpts)
				}
			}
		}()
	}
dispatch:
	for i := range cfg.Targets {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sr.Entries = entries
	for _, e := range entries {
		if e.Verdict != "PASS" {
			sr.AllPassed = false
		}
	}
	return sr, nil
}

func runSuiteEntry(ctx context.Context, baseDir string, entry SuiteEntry, runOpts SuiteRunOptions) SuiteEntryReport {
	input := entry.Input
	if input == nil {
		input = map[string]any{}
	}
	if entry.InputFile != "" {
		inPath := resolveSuitePath(baseDir, entry.InputFile)
		clean := filepath.Clean(inPath)
		root, rErr := os.OpenRoot(filepath.Dir(clean))
		if rErr == nil {
			raw, readErr := root.ReadFile(filepath.Base(clean))
			_ = root.Close()
			if readErr == nil {
				_ = json.Unmarshal(raw, &input)
			}
		}
	}

	targetURL := entry.TargetURL
	if targetURL == "" && entry.TargetURLEnv != "" {
		targetURL = os.Getenv(entry.TargetURLEnv)
	}
	pgDSN := ""
	if entry.PostgresDSNEnv != "" {
		pgDSN = os.Getenv(entry.PostgresDSNEnv)
	}

	opts := Options{
		Input:            input,
		TargetURL:        targetURL,
		PostgresDSN:      pgDSN,
		StripeTestKeyEnv: entry.StripeTestKeyEnv,
		MCPURL:           entry.MCPURL,
		ActionTool:       entry.ActionTool,
		UndoTool:         entry.UndoTool,
		ProbeTool:        entry.ProbeTool,
		FilterPhases:     runOpts.FilterPhases,
		SkipPhases:       runOpts.SkipPhases,
	}
	driver := entry.Driver
	repro := ""
	if entry.MCPURL != "" {
		opts.Mode = ModeMCP
		if driver == "" {
			driver = string(ocs.DriverMCP)
		}
		repro = fmt.Sprintf("sagactl verify --mcp-url %s --action-tool %s --undo-tool %s", entry.MCPURL, entry.ActionTool, entry.UndoTool)
	} else {
		opts.Mode = ModeManifest
		opts.ManifestPath = resolveSuitePath(baseDir, entry.Manifest)
		if driver == "" {
			if m, errs := ocs.ValidateFile(opts.ManifestPath); len(errs) == 0 && m != nil {
				driver = string(m.Spec.Driver)
			}
		}
		repro = fmt.Sprintf("sagactl verify --manifest %s", entry.Manifest)
		if targetURL != "" {
			repro += fmt.Sprintf(" --target-url %s", targetURL)
		}
	}

	name := entry.Name
	if name == "" {
		name = entry.ActionTool
		if name == "" {
			name = entry.Manifest
		}
	}

	er := SuiteEntryReport{
		Name:         name,
		Driver:       driver,
		KnownCaveats: entry.KnownCaveats,
		ReproCommand: repro,
	}

	report, runErr := Run(ctx, opts)
	if runErr != nil {
		er.Verdict = "ERROR"
		er.Error = runErr.Error()
	} else {
		er.Report = report
		if report.AllPassed {
			er.Verdict = "PASS"
		} else {
			er.Verdict = "FAIL"
		}
	}
	return er
}

func resolveSuitePath(baseDir, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(baseDir, p)
}

// FormatJSON renders the suite report as indented JSON.
func (sr *SuiteReport) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(sr, "", "  ")
}

// FormatMarkdown renders a publishable multi-API summary matrix with reproduction commands.
func (sr *SuiteReport) FormatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Sagad Undo Compatibility Report: %s\n\n", sr.SuiteName)
	fmt.Fprintf(&b, "Generated: `%s`\n\n", sr.GeneratedAt)
	b.WriteString("| Tool | Driver | Roundtrip | Retry Dedup | Mid-Forward Timeout | Concurrent Drift | Mid-Compensate Crash | Guard/Gate | Verdict |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	order := []PhaseName{
		PhaseHappyPathRoundtrip,
		PhaseClientRetryDedup,
		PhaseMidForwardTimeout,
		PhaseConcurrentDriftCAS,
		PhaseMidCompensateRecovery,
		PhaseGuardOrGateBoundary,
	}
	for _, e := range sr.Entries {
		cells := make([]string, len(order))
		for i, ph := range order {
			cells[i] = "-"
			if e.Report != nil {
				for _, pr := range e.Report.Phases {
					if pr.Phase == ph {
						cells[i] = string(pr.Status)
						break
					}
				}
			}
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s | %s | %s | %s | %s | **%s** |\n",
			e.Name, e.Driver, cells[0], cells[1], cells[2], cells[3], cells[4], cells[5], e.Verdict)
	}
	b.WriteString("\n## Reproduction & Caveats\n\n")
	for _, e := range sr.Entries {
		fmt.Fprintf(&b, "### `%s` (%s)\n\n", e.Name, e.Verdict)
		fmt.Fprintf(&b, "```bash\n%s\n```\n", e.ReproCommand)
		if e.Error != "" {
			fmt.Fprintf(&b, "\nError: `%s`\n", e.Error)
		}
		if e.Report != nil {
			for _, p := range e.Report.Phases {
				if p.Status == StatusFail {
					fmt.Fprintf(&b, "- Failure in `%s`: %s\n", p.Phase, p.Detail)
				}
			}
		}
		for _, c := range e.KnownCaveats {
			fmt.Fprintf(&b, "- Caveat: %s\n", c)
		}
		b.WriteString("\n")
	}
	return b.String()
}
