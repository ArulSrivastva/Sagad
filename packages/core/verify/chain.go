package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"gopkg.in/yaml.v3"
)

// ChainConfig is a multi-step chain loaded from YAML.
type ChainConfig struct {
	Name  string      `yaml:"name" json:"name"`
	Steps []ChainStep `yaml:"steps" json:"steps"`
}

// ChainStep is a suite target plus what only a chain asks of it.
type ChainStep struct {
	SuiteEntry `yaml:",inline"`
	// DriftHook is a command that changes the target from outside.
	DriftHook string `yaml:"driftHook,omitempty" json:"drift_hook,omitempty"`
	// IgnoreFields are JSON keys or dot-paths left out when two probes are compared.
	IgnoreFields []string `yaml:"ignoreFields,omitempty" json:"ignore_fields,omitempty"`
	// DependsOn names earlier steps that have to run before this one when trials
	// reorder the chain. Left out, the step stays behind the one before it; an
	// empty list lets it move anywhere.
	DependsOn *[]string `yaml:"dependsOn,omitempty" json:"depends_on,omitempty"`
}

// LoadChain reads and strictly parses a ChainConfig YAML file.
func LoadChain(path string) (*ChainConfig, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("verify: read chain file: %w", err)
	}
	var cfg ChainConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("verify: parse chain file %s: %w", path, err)
	}
	if len(cfg.Steps) < 2 {
		return nil, fmt.Errorf("verify: chain %s needs at least two steps, got %d", path, len(cfg.Steps))
	}
	if cfg.Name == "" {
		cfg.Name = filepath.Base(path)
	}
	seen := map[string]int{}
	for i := range cfg.Steps {
		st := &cfg.Steps[i]
		if st.Name == "" {
			st.Name = st.Manifest
		}
		if st.Manifest == "" || st.MCPURL != "" {
			return nil, fmt.Errorf("verify: chain step %d (%s) needs a manifest, an mcpUrl tool pair has no undo contract", i+1, st.Name)
		}
		if first := seen[st.Name]; first > 0 {
			return nil, fmt.Errorf("verify: chain steps %d and %d have the same name %q", first, i+1, st.Name)
		}
		if st.DependsOn != nil {
			for _, dep := range *st.DependsOn {
				if seen[dep] == 0 {
					return nil, fmt.Errorf("verify: chain step %d (%s) dependsOn %q, which is not an earlier step", i+1, st.Name, dep)
				}
			}
		}
		seen[st.Name] = i + 1
	}
	return &cfg, nil
}

// chainStep is one step of a chain, ready to run.
type chainStep struct {
	ChainStep
	seq      int           // position in the chain and step_seq in the ledger
	manifest *ocs.Manifest // with a tool name of its own, so two steps can share a file
	proxy    *faultProxy   // nil unless the step has an http target URL
	leftBy   PhaseName     // the last case that did not put the target back
}

func (st *chainStep) String() string { return fmt.Sprintf("step %d (%s)", st.seq, st.Name) }

func (st *chainStep) reversible() bool {
	return st.manifest.Spec.Reversibility == ocs.ReversibilityReversible
}

// gated reports whether the step stops at an approval gate before it writes.
func (st *chainStep) gated() bool {
	gp := st.manifest.Spec.GatePolicy
	return st.manifest.Spec.Reversibility == ocs.ReversibilityIrreversible || (gp != nil && gp.RequireApproval)
}

// chain runs every fault case of one chain file.
type chain struct {
	steps     []*chainStep
	report    *Report
	runner    *runner.Runner
	policy    *policy.Engine
	recorder  *audit.ChainRecorder
	manifests map[string]*ocs.Manifest
	secrets   map[string]string
	ledgerDir string
	closers   []func()

	undoing atomic.Bool // read by every fault proxy
	cur     *chainCase  // the case that is running
	// rollback is a field so that a test can undo in the wrong order.
	rollback func(ctx context.Context, cc *chainCase) error
}

func runChainMode(ctx context.Context, opts Options) (*Report, error) {
	cfg, err := LoadChain(opts.ChainPath)
	if err != nil {
		return nil, err
	}
	c, err := newChain(ctx, cfg, filepath.Dir(filepath.Clean(opts.ChainPath)))
	if err != nil {
		return nil, err
	}
	defer c.close()
	c.runner.OnRetry = opts.events.driverRetry
	for _, st := range c.steps {
		if st.proxy != nil {
			st.proxy.events = opts.events
		}
	}
	if opts.ChainTrials > 0 {
		return c.runTrials(ctx, opts.ChainTrials, opts.Seed)
	}
	return c.run(ctx)
}

func newChain(ctx context.Context, cfg *ChainConfig, baseDir string) (_ *chain, err error) {
	c := &chain{
		report:    &Report{ToolName: cfg.Name, Mode: ModeChain},
		manifests: map[string]*ocs.Manifest{},
		secrets:   map[string]string{},
		rollback: func(ctx context.Context, cc *chainCase) error {
			_, err := cc.exec.RollbackRun(ctx, cc.runID, "verifier", "chain rollback")
			return err
		},
	}
	defer func() {
		if err != nil {
			c.close()
		}
	}()
	for i, entry := range cfg.Steps {
		if err := c.addStep(ctx, i+1, entry, baseDir); err != nil {
			return nil, fmt.Errorf("verify: chain step %d (%s): %w", i+1, entry.Name, err)
		}
	}
	for _, st := range c.steps[:len(c.steps)-1] {
		if st.gated() {
			return nil, fmt.Errorf("verify: chain %s waits for an approval, only the last step may do that", st)
		}
	}

	netCfg := runner.HTTPDriverConfig{AllowPrivateNetwork: true}
	mcpDriver := runner.NewMCPDriver(netCfg)
	pgDriver := runner.NewPostgresDriverManager()
	c.closers = append(c.closers, func() { _ = mcpDriver.Close() }, pgDriver.Close)
	c.runner = runner.NewRunner(fallbackSecretProvider{overrides: c.secrets})
	c.runner.RegisterDriver(ocs.DriverHTTP, chainDriver{runner.NewHTTPDriver(netCfg), c})
	c.runner.RegisterDriver(ocs.DriverMCP, chainDriver{mcpDriver, c})
	c.runner.RegisterDriver(ocs.DriverPostgres, chainDriver{pgDriver, c})

	c.policy, err = policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "verify-chain", Tool: "*", Action: policy.ActionAllow}},
	}, c.manifests)
	if err != nil {
		return nil, err
	}
	if c.recorder, err = audit.NewChainRecorder([]byte(strings.Repeat("v", 32))); err != nil {
		return nil, err
	}
	c.ledgerDir, err = os.MkdirTemp("", "sagad-verify-*")
	return c, err
}

func (c *chain) close() {
	for _, fn := range c.closers {
		fn()
	}
	if c.ledgerDir != "" {
		_ = os.RemoveAll(c.ledgerDir)
	}
}

func (c *chain) addStep(ctx context.Context, seq int, entry ChainStep, baseDir string) error {
	m, errs := ocs.ValidateFile(resolveSuitePath(baseDir, entry.Manifest))
	if len(errs) > 0 {
		return fmt.Errorf("manifest validation failed: %w", errs[0])
	}
	if entry.InputFile != "" {
		raw, err := os.ReadFile(filepath.Clean(resolveSuitePath(baseDir, entry.InputFile)))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &entry.Input); err != nil {
			return fmt.Errorf("parse %s: %w", entry.InputFile, err)
		}
	}
	if entry.TargetURL == "" && entry.TargetURLEnv != "" {
		if entry.TargetURL = os.Getenv(entry.TargetURLEnv); entry.TargetURL == "" {
			// The manifest's own URL would be next in line, and that is production.
			return fmt.Errorf("targetUrlEnv %s is not set", entry.TargetURLEnv)
		}
	}

	st := &chainStep{ChainStep: entry, seq: seq}
	targetURL := entry.TargetURL
	if m.Spec.Driver == ocs.DriverHTTP && targetURL != "" {
		proxy, err := newFaultProxy(targetURL)
		if err != nil {
			return fmt.Errorf("start fault proxy: %w", err)
		}
		proxy.undoing = &c.undoing
		c.closers = append(c.closers, proxy.close)
		st.proxy, targetURL = proxy, proxy.url()
	}
	manifest := *cloneManifestWithTarget(m, targetURL)
	manifest.Metadata.Name = fmt.Sprintf("%s.step%d", m.Metadata.Name, seq)

	secret, err := chainSecret(ctx, m, entry)
	if err != nil {
		return err
	}
	if secret != "" {
		// Two steps may name the same credentialRef and still use two accounts.
		manifest.Spec.CredentialRef = manifest.Metadata.Name
		c.secrets[manifest.Metadata.Name] = secret
	}
	st.manifest = &manifest
	c.manifests[manifest.Metadata.Name] = &manifest
	c.steps = append(c.steps, st)
	return nil
}

// chainSecret finds the credential of a step, so that a missing one shows up before
// anything is written.
func chainSecret(ctx context.Context, m *ocs.Manifest, entry ChainStep) (string, error) {
	isPostgres := m.Spec.Driver == ocs.DriverPostgres
	env := entry.StripeTestKeyEnv
	if isPostgres {
		env = entry.PostgresDSNEnv
	}
	switch v := os.Getenv(env); {
	case v != "" && (isPostgres || m.Spec.CredentialRef != ""):
		return v, nil
	case m.Spec.CredentialRef != "":
		return runner.EnvSecretProvider{}.Resolve(ctx, m.Spec.CredentialRef)
	case isPostgres:
		return "", errors.New("postgresDsnEnv is required for postgres manifests")
	}
	return "", nil
}

// chainDriver hands every call to the real driver. It is the one place that knows
// what the executor is doing, for every kind of target.
type chainDriver struct {
	runner.Driver
	c *chain
}

// ExecuteForward drops the answer of exactly this call if the case asks for it. A
// probe can be a POST as well, so the proxy could not pick the forward on its own.
func (d chainDriver) ExecuteForward(ctx context.Context, req runner.ExecRequest) (*runner.ExecResult, error) {
	if cc := d.c.cur; cc.losing != nil {
		cc.lostCall = req.Context
		cc.losing.dropNextForward.Store(true)
		defer cc.losing.dropNextForward.Store(false)
	}
	return d.Driver.ExecuteForward(ctx, req)
}

// ExecuteCompensate writes down the order of the undo calls and tells the fault
// proxies that this is an undo.
func (d chainDriver) ExecuteCompensate(ctx context.Context, req runner.ExecRequest) (*runner.ExecResult, error) {
	d.c.cur.undoCalls = append(d.c.cur.undoCalls, req.Context.Tx.StepSeq)
	d.c.undoing.Store(true)
	defer d.c.undoing.Store(false)
	return d.Driver.ExecuteCompensate(ctx, req)
}
