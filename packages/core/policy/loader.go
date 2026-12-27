package policy

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const policyAPIVersion = "policy.sagad.io/v1alpha1"

var validOps = map[string]bool{
	"eq": true, "neq": true, "gt": true, "gte": true,
	"lt": true, "lte": true, "in": true, "contains": true,
}

var validActions = map[Action]bool{
	ActionAllow:        true,
	ActionGateApproval: true,
	ActionDelayOutbox:  true,
	ActionDeny:         true,
}

// LoadFile reads and strictly parses a sagad.policy.yaml file.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	return Parse(data)
}

// Parse strictly decodes YAML bytes with KnownFields(true) and enforces fail-closed invariants.
func Parse(raw []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("policy: decode yaml: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("policy: multiple YAML documents are not permitted")
	}
	if err := validateConfig(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func validateConfig(cfg *Config) error {
	if cfg.APIVersion != policyAPIVersion {
		return fmt.Errorf("policy: invalid apiVersion %q: expected %q", cfg.APIVersion, policyAPIVersion)
	}
	if strings.TrimSpace(cfg.Version) == "" {
		return fmt.Errorf("policy: version is required")
	}
	if strings.ToLower(cfg.DefaultAction) != "deny" {
		return fmt.Errorf("policy: defaultAction must be \"deny\" (fail-closed), got %q", cfg.DefaultAction)
	}
	seenIDs := make(map[string]bool, len(cfg.Rules))
	for _, r := range cfg.Rules {
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("policy: rule id must not be empty")
		}
		if seenIDs[r.ID] {
			return fmt.Errorf("policy: duplicate rule id %q", r.ID)
		}
		seenIDs[r.ID] = true
		if strings.TrimSpace(r.Tool) == "" {
			return fmt.Errorf("policy: rule %q missing tool pattern", r.ID)
		}
		if _, err := path.Match(r.Tool, ""); err != nil {
			return fmt.Errorf("policy: rule %q has invalid tool glob %q: %w", r.ID, r.Tool, err)
		}
		if !validActions[r.Action] {
			return fmt.Errorf("policy: rule %q has invalid action %q", r.ID, r.Action)
		}
		if cl := r.CumulativeLimit; cl != nil {
			if strings.TrimSpace(cl.Field) == "" {
				return fmt.Errorf("policy: rule %q cumulativeLimit missing field", r.ID)
			}
			if cl.MaxTotal <= 0 {
				return fmt.Errorf("policy: rule %q cumulativeLimit maxTotal must be > 0", r.ID)
			}
			if cl.Scope != "run" && cl.Scope != "entity" {
				return fmt.Errorf("policy: rule %q cumulativeLimit scope must be \"run\" or \"entity\", got %q", r.ID, cl.Scope)
			}
			if cl.Scope == "entity" && strings.TrimSpace(cl.GroupByField) == "" {
				return fmt.Errorf("policy: rule %q cumulativeLimit scope=\"entity\" requires groupByField", r.ID)
			}
			if cl.Action != ActionGateApproval && cl.Action != ActionDeny {
				return fmt.Errorf("policy: rule %q cumulativeLimit action must be GATE_APPROVAL or DENY, got %q", r.ID, cl.Action)
			}
		}
		for _, p := range r.When {
			if strings.TrimSpace(p.Field) == "" {
				return fmt.Errorf("policy: rule %q predicate missing field", r.ID)
			}
			if !validOps[p.Op] {
				return fmt.Errorf("policy: rule %q predicate has invalid op %q", r.ID, p.Op)
			}
		}
	}
	return nil
}
