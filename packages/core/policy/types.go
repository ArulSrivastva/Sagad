// Package policy implements the deterministic fail-closed policy-engine evaluator.
package policy

import "github.com/ArulSrivastva/Sagad/packages/core/ocs"

// Action is the deterministic decision emitted by policy-engine before external I/O.
type Action string

const (
	ActionAllow        Action = "ALLOW"
	ActionGateApproval Action = "GATE_APPROVAL"
	ActionDelayOutbox  Action = "DELAY_OUTBOX"
	ActionDeny         Action = "DENY"
)

// Config represents a parsed sagad.policy.yaml document.
type Config struct {
	APIVersion    string `yaml:"apiVersion" json:"apiVersion"`
	Version       string `yaml:"version" json:"version"`
	DefaultAction string `yaml:"defaultAction" json:"defaultAction"`
	Rules         []Rule `yaml:"rules" json:"rules"`
}

// CumulativeLimit enforces a rolling spend/count cap across a run or entity
// inside policy.sagad.io/v1alpha1 before allowing the next mutation.
type CumulativeLimit struct {
	Field        string  `yaml:"field" json:"field"`
	MaxTotal     float64 `yaml:"maxTotal" json:"maxTotal"`
	Scope        string  `yaml:"scope" json:"scope"` // "run" or "entity"
	GroupByField string  `yaml:"groupByField,omitempty" json:"groupByField,omitempty"`
	Window       string  `yaml:"window,omitempty" json:"window,omitempty"`
	Action       Action  `yaml:"action" json:"action"` // "GATE_APPROVAL" or "DENY"
}

// Rule defines a single ordered deterministic policy rule.
type Rule struct {
	ID              string           `yaml:"id" json:"id"`
	Tool            string           `yaml:"tool" json:"tool"`
	Reversibility   string           `yaml:"reversibility,omitempty" json:"reversibility,omitempty"`
	Mode            string           `yaml:"mode,omitempty" json:"mode,omitempty"`
	When            []Predicate      `yaml:"when,omitempty" json:"when,omitempty"`
	CumulativeLimit *CumulativeLimit `yaml:"cumulativeLimit,omitempty" json:"cumulativeLimit,omitempty"`
	Action          Action           `yaml:"action" json:"action"`
	Reason          string           `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// Predicate evaluates a deterministic condition against a tool call's input map.
type Predicate struct {
	Field string `yaml:"field" json:"field"`
	Op    string `yaml:"op" json:"op"`
	Value any    `yaml:"value" json:"value"`
}

// EvalRequest describes a single tool call to evaluate.
type EvalRequest struct {
	ToolName string
	Mode     string
	Input    map[string]any
}

// EvalDecision captures the deterministic policy outcome.
type EvalDecision struct {
	Action           Action
	RuleID           string
	Reason           string
	Reversibility    string
	Manifest         *ocs.Manifest
	CumulativeLimits []CumulativeLimit
}

// DefaultFailClosedPolicy returns the built-in fail-closed policy when no
// custom sagad.policy.yaml is provided.
func DefaultFailClosedPolicy() *Config {
	return &Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "0.1.0",
		DefaultAction: "deny",
		Rules:         nil,
	}
}
