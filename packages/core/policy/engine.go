package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Engine deterministically evaluates tool calls against a policy Config and
// pre-compiled OCS v0.1 inputSchemas with sub-millisecond runtime latency.
type Engine struct {
	cfg       *Config
	manifests map[string]*ocs.Manifest
	schemas   map[string]*jsonschema.Schema
}

// NewEngine pre-compiles every manifest's spec.inputSchema at startup.
func NewEngine(cfg *Config, manifests map[string]*ocs.Manifest) (*Engine, error) {
	if cfg == nil {
		cfg = DefaultFailClosedPolicy()
	}
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	compiled := make(map[string]*jsonschema.Schema, len(manifests))
	for name, m := range manifests {
		if m.Spec.InputSchema == nil {
			continue
		}
		b, err := json.Marshal(m.Spec.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("policy: marshal inputSchema for %s: %w", name, err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("policy: parse inputSchema for %s: %w", name, err)
		}
		c := jsonschema.NewCompiler()
		id := "https://sagad.io/schemas/policy/" + name + ".json"
		if err := c.AddResource(id, doc); err != nil {
			return nil, err
		}
		s, err := c.Compile(id)
		if err != nil {
			return nil, fmt.Errorf("policy: compile inputSchema for %s: %w", name, err)
		}
		compiled[name] = s
	}
	return &Engine{
		cfg:       cfg,
		manifests: manifests,
		schemas:   compiled,
	}, nil
}

// PolicyVersion returns the configured policy version string.
func (e *Engine) PolicyVersion() string {
	return e.cfg.Version
}

// Evaluate applies deterministic fail-closed precedence and non-downgrade invariants.
func (e *Engine) Evaluate(req EvalRequest) EvalDecision {
	manifest, ok := e.manifests[req.ToolName]
	if !ok {
		return EvalDecision{
			Action:        ActionDeny,
			RuleID:        "builtin.unbound_tool",
			Reason:        "tool has no registered OCS v0.1 manifest",
			Reversibility: "unknown",
		}
	}

	rev := string(manifest.Spec.Reversibility)
	if sch := e.schemas[req.ToolName]; sch != nil {
		input := req.Input
		if input == nil {
			input = map[string]any{}
		}
		if err := sch.Validate(input); err != nil {
			return EvalDecision{
				Action:        ActionDeny,
				RuleID:        "builtin.invalid_input_schema",
				Reason:        err.Error(),
				Reversibility: rev,
				Manifest:      manifest,
			}
		}
	}

	requireApproval := manifest.Spec.GatePolicy != nil && manifest.Spec.GatePolicy.RequireApproval
	minAction := ActionAllow
	defaultRuleID := "builtin.manifest_allow"
	defaultReason := "permitted by manifest reversibility"
	switch {
	case manifest.Spec.Reversibility == ocs.ReversibilityIrreversible || requireApproval:
		minAction = ActionGateApproval
		defaultRuleID = "builtin.irreversible_gate"
		defaultReason = "irreversible or approval-required action"
	case manifest.Spec.Reversibility == ocs.ReversibilityDelayedRecall:
		minAction = ActionDelayOutbox
		defaultRuleID = "builtin.delayed_recall_outbox"
		defaultReason = "delayed_recall action held in transactional outbox"
	}

	// Non-downgrade invariant: evaluate ALL matching rules so DENY always wins
	// and highest safety rank governs even when a broader ALLOW appears earlier.
	bestAction := minAction
	bestRuleID := defaultRuleID
	bestReason := defaultReason
	matchedAny := false

	var limits []CumulativeLimit
	for _, rule := range e.cfg.Rules {
		if !ruleMatches(rule, req, rev) {
			continue
		}
		if rule.CumulativeLimit != nil {
			limits = append(limits, *rule.CumulativeLimit)
		}
		if !matchedAny {
			matchedAny = true
			action := rule.Action
			reason := rule.Reason
			if action != ActionDeny && actionRank(action) < actionRank(minAction) {
				action = minAction
				reason = defaultReason + " (non-downgrade enforced over rule " + rule.ID + ")"
			}
			bestAction = action
			bestRuleID = rule.ID
			bestReason = reason
			if bestAction == ActionDeny {
				break
			}
			continue
		}
		if actionRank(rule.Action) > actionRank(bestAction) {
			bestAction = rule.Action
			bestRuleID = rule.ID
			bestReason = rule.Reason
			if bestAction == ActionDeny {
				break
			}
		}
	}

	return EvalDecision{
		Action:           bestAction,
		RuleID:           bestRuleID,
		Reason:           bestReason,
		Reversibility:    rev,
		Manifest:         manifest,
		CumulativeLimits: limits,
	}
}

func actionRank(a Action) int {
	switch a {
	case ActionAllow:
		return 0
	case ActionDelayOutbox:
		return 1
	case ActionGateApproval:
		return 2
	case ActionDeny:
		return 3
	default:
		return 3
	}
}

func ruleMatches(r Rule, req EvalRequest, rev string) bool {
	matched, err := path.Match(r.Tool, req.ToolName)
	if err != nil || !matched {
		return false
	}
	if r.Reversibility != "" && r.Reversibility != "*" && r.Reversibility != rev {
		return false
	}
	if r.Mode != "" && r.Mode != "*" && r.Mode != req.Mode {
		return false
	}
	for _, pred := range r.When {
		if !evalPredicate(pred, req.Input) {
			return false
		}
	}
	return true
}

func evalPredicate(p Predicate, input map[string]any) bool {
	val, ok := lookupDotPath(input, p.Field)
	if !ok {
		return false
	}
	switch p.Op {
	case "eq":
		return fmt.Sprint(val) == fmt.Sprint(p.Value)
	case "neq":
		return fmt.Sprint(val) != fmt.Sprint(p.Value)
	case "gt", "gte", "lt", "lte":
		ln, lok := toFloat64(val)
		rn, rok := toFloat64(p.Value)
		if !lok || !rok {
			return false
		}
		switch p.Op {
		case "gt":
			return ln > rn
		case "gte":
			return ln >= rn
		case "lt":
			return ln < rn
		case "lte":
			return ln <= rn
		}
	case "in":
		list, ok := p.Value.([]any)
		if !ok {
			return false
		}
		vs := fmt.Sprint(val)
		for _, item := range list {
			if vs == fmt.Sprint(item) {
				return true
			}
		}
		return false
	case "contains":
		return strings.Contains(fmt.Sprint(val), fmt.Sprint(p.Value))
	}
	return false
}

func lookupDotPath(m map[string]any, dotPath string) (any, bool) {
	if m == nil {
		return nil, false
	}
	parts := strings.Split(dotPath, ".")
	var curr any = m
	for _, part := range parts {
		obj, ok := curr.(map[string]any)
		if !ok {
			return nil, false
		}
		next, ok := obj[part]
		if !ok {
			return nil, false
		}
		curr = next
	}
	return curr, true
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}
