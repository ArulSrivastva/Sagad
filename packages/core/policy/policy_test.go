package policy_test

import (
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
)

func testManifests() map[string]*ocs.Manifest {
	return map[string]*ocs.Manifest{
		"stripe.customer_balance.credit": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "stripe.customer_balance.credit", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityReversible,
				Driver:        ocs.DriverHTTP,
				InputSchema: map[string]any{
					"type":     "object",
					"required": []any{"amount_cents"},
				},
				Forward: &ocs.Operation{TimeoutMs: 1000, Method: "POST", URL: "https://api.stripe.com/v1/balance"},
			},
		},
		"stripe.refund.create": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "stripe.refund.create", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityIrreversible,
				Driver:        ocs.DriverHTTP,
				GatePolicy:    &ocs.GatePolicy{RequireApproval: true},
				InputSchema:   map[string]any{"type": "object"},
				Forward:       &ocs.Operation{TimeoutMs: 1000, Method: "POST", URL: "https://api.stripe.com/v1/refunds"},
			},
		},
		"webhook.email.send": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "webhook.email.send", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityDelayedRecall,
				Driver:        ocs.DriverHTTP,
				RecallWindow:  "30s",
				InputSchema:   map[string]any{"type": "object"},
				Forward:       &ocs.Operation{TimeoutMs: 1000, Method: "POST", URL: "https://hooks.example.com/email"},
			},
		},
	}
}

func TestPolicyParseRejectsUnknownField(t *testing.T) {
	bad := []byte(`
apiVersion: policy.sagad.io/v1alpha1
version: 0.1.0
defaultAction: deny
bogusField: true
rules: []
`)
	if _, err := policy.Parse(bad); err == nil {
		t.Fatal("expected unknown YAML field error")
	}
}

func TestPolicyEvaluateRulesAndNonDowngrade(t *testing.T) {
	raw := []byte(`
apiVersion: policy.sagad.io/v1alpha1
version: 0.1.0
defaultAction: deny
rules:
  - id: gate-large-credit
    tool: "stripe.*"
    reversibility: reversible
    when:
      - field: amount_cents
        op: gt
        value: 10000
    action: GATE_APPROVAL
    reason: "credit exceeds $100 autonomous cap"
  - id: try-downgrade-refund
    tool: "stripe.refund.create"
    action: ALLOW
    reason: "should never bypass irreversible gate"
  - id: try-downgrade-email
    tool: "webhook.email.send"
    action: ALLOW
    reason: "should never bypass delayed_recall outbox"
`)
	cfg, err := policy.Parse(raw)
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	eng, err := policy.NewEngine(cfg, testManifests())
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	cases := []struct {
		name       string
		req        policy.EvalRequest
		wantAction policy.Action
		wantRule   string
	}{
		{
			name:       "unbound tool denied",
			req:        policy.EvalRequest{ToolName: "unknown.tool", Mode: "live"},
			wantAction: policy.ActionDeny,
			wantRule:   "builtin.unbound_tool",
		},
		{
			name:       "invalid input schema denied",
			req:        policy.EvalRequest{ToolName: "stripe.customer_balance.credit", Mode: "live", Input: map[string]any{}},
			wantAction: policy.ActionDeny,
			wantRule:   "builtin.invalid_input_schema",
		},
		{
			name:       "small reversible credit allowed",
			req:        policy.EvalRequest{ToolName: "stripe.customer_balance.credit", Mode: "live", Input: map[string]any{"amount_cents": 4500}},
			wantAction: policy.ActionAllow,
			wantRule:   "builtin.manifest_allow",
		},
		{
			name:       "large reversible credit gated",
			req:        policy.EvalRequest{ToolName: "stripe.customer_balance.credit", Mode: "live", Input: map[string]any{"amount_cents": 50000}},
			wantAction: policy.ActionGateApproval,
			wantRule:   "gate-large-credit",
		},
		{
			name:       "ALLOW rule cannot downgrade irreversible",
			req:        policy.EvalRequest{ToolName: "stripe.refund.create", Mode: "live", Input: map[string]any{}},
			wantAction: policy.ActionGateApproval,
			wantRule:   "try-downgrade-refund",
		},
		{
			name:       "ALLOW rule cannot downgrade delayed_recall",
			req:        policy.EvalRequest{ToolName: "webhook.email.send", Mode: "live", Input: map[string]any{}},
			wantAction: policy.ActionDelayOutbox,
			wantRule:   "try-downgrade-email",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := eng.Evaluate(tc.req)
			if dec.Action != tc.wantAction || dec.RuleID != tc.wantRule {
				t.Fatalf("got (%s, %s), want (%s, %s)", dec.Action, dec.RuleID, tc.wantAction, tc.wantRule)
			}
		})
	}
}

func BenchmarkPolicyEvaluate(b *testing.B) {
	eng, err := policy.NewEngine(policy.DefaultFailClosedPolicy(), testManifests())
	if err != nil {
		b.Fatal(err)
	}
	req := policy.EvalRequest{
		ToolName: "stripe.customer_balance.credit",
		Mode:     "live",
		Input:    map[string]any{"amount_cents": 4500},
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.Evaluate(req)
	}
}
