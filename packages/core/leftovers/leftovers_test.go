package leftovers

import (
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

func TestLeftoversReportFormattingAndRedaction(t *testing.T) {
	t.Setenv("SAGAD_STRIPE_TEST_KEY", "sk_test_secretvalue_123456")

	var empty Report
	if !empty.IsEmpty() {
		t.Fatal("expected empty LeftoversReport IsEmpty()==true")
	}

	decls := []ocs.LeftoverDeclaration{
		{
			Kind:                 "email",
			Description:          "Customer receipt email already sent to user@example.com",
			SuggestedRemediation: "Send follow-up correction email referencing ticket {{ .input.ticket }}",
			DraftTemplate:        "Hi, we reversed the credit for {{ .input.ticket }} (ignore sk_test_secretvalue_123456).",
		},
	}
	sideEffects := BuildDeclaredSideEffects(decls, map[string]any{"ticket": "T-881"})

	rep := &Report{
		Target:     "stripe.customer_balance.credit",
		ReasonCode: "UNDO_PERMISSION_DENIED",
		Undone:     []string{"Reverted Postgres order status"},
		ResidualDiffs: []ResidualItem{
			{Path: "$.balance", Want: "0", Got: "-4500"},
		},
		SideEffects:     sideEffects,
		Recommendations: []string{"Verify undo credentials for Bearer tok_secret_999999 and revert manually."},
	}
	if rep.IsEmpty() {
		t.Fatal("expected non-empty report")
	}
	txt := rep.FormatText()
	for _, want := range []string{
		"What was undone:",
		"Reverted Postgres order status",
		"What is left over:",
		"Residual $.balance: expected 0, still -4500",
		"Customer receipt email already sent",
		"Draft follow-up: Hi, we reversed the credit for T-881",
		"Recommended human action:",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("missing %q in FormatText():\n%s", want, txt)
		}
	}
	for _, leak := range []string{"sk_test_secretvalue_123456", "tok_secret_999999"} {
		if strings.Contains(txt, leak) {
			t.Fatalf("secret %q leaked in FormatText():\n%s", leak, txt)
		}
	}
}
