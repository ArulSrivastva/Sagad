package ocs_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

func baseReversibleManifest() *ocs.Manifest {
	return &ocs.Manifest{
		APIVersion: ocs.APIVersion,
		Kind:       ocs.Kind,
		Metadata:   ocs.Metadata{Name: "stripe.charge", Version: "1.0.0"},
		Spec: ocs.Spec{
			Reversibility: ocs.ReversibilityReversible,
			Driver:        ocs.DriverHTTP,
			Forward:       &ocs.Operation{TimeoutMs: 5000, Method: "POST", URL: "https://api.example.com/charges"},
			Compensate:    &ocs.Operation{TimeoutMs: 5000, Method: "POST", URL: "https://api.example.com/refunds"},
			DriftCheck:    &ocs.DriftCheck{Mode: "strict_cas", Expression: "a == b"},
			Audit:         &ocs.AuditConfig{RedactFields: []string{"$.headers.Authorization", "$.body.token"}},
		},
	}
}

func TestDiffManifests_SafeVsRegressive(t *testing.T) {
	t.Run("safe_upgrade_has_no_regressions", func(t *testing.T) {
		oldM := baseReversibleManifest()
		newM := baseReversibleManifest()
		newM.Metadata.Version = "1.1.0"
		newM.Spec.Audit.RedactFields = append(newM.Spec.Audit.RedactFields, "$.body.secret")
		newM.Spec.GatePolicy = &ocs.GatePolicy{RequireApproval: true}

		d := ocs.DiffManifests(oldM, newM)
		if d.HasRegressions || len(d.Regressions) != 0 {
			t.Fatalf("expected no regressions, got %+v", d.Regressions)
		}
		if len(d.Changes) != 3 {
			t.Fatalf("expected 3 safe changes, got %+v", d.Changes)
		}
		if strings.Contains(d.FormatText(), "[BREAKING]") {
			t.Fatalf("unexpected [BREAKING] in safe diff:\n%s", d.FormatText())
		}
	})

	t.Run("detects_all_breaking_regressions", func(t *testing.T) {
		oldM := baseReversibleManifest()
		newM := baseReversibleManifest()
		newM.Spec.Reversibility = ocs.ReversibilityIrreversible
		newM.Spec.Compensate = nil
		newM.Spec.DriftCheck = &ocs.DriftCheck{Mode: "warn_only"}
		newM.Spec.Audit.RedactFields = []string{"$.headers.Authorization"}

		d := ocs.DiffManifests(oldM, newM)
		if !d.HasRegressions {
			t.Fatalf("expected HasRegressions=true")
		}
		var fields []string
		for _, r := range d.Regressions {
			fields = append(fields, r.Field)
		}
		for _, want := range []string{
			"spec.reversibility",
			"spec.compensate",
			"spec.driftCheck.mode",
			"spec.audit.redactFields",
		} {
			if !slices.Contains(fields, want) {
				t.Fatalf("expected regression on %q, got %v", want, fields)
			}
		}
		out := d.FormatText()
		if !strings.Contains(out, "[BREAKING]") {
			t.Fatalf("expected [BREAKING] in output:\n%s", out)
		}
	})

	t.Run("strengthening_irreversible_to_reversible_is_safe", func(t *testing.T) {
		oldM := baseReversibleManifest()
		oldM.Spec.Reversibility = ocs.ReversibilityIrreversible
		oldM.Spec.Compensate = nil
		oldM.Spec.DriftCheck = &ocs.DriftCheck{Mode: "none"}

		newM := baseReversibleManifest()
		d := ocs.DiffManifests(oldM, newM)
		if d.HasRegressions {
			t.Fatalf("expected safe upgrade without regressions, got %+v", d.Regressions)
		}
		if len(d.Changes) != 3 {
			t.Fatalf("expected 3 improvements, got %+v", d.Changes)
		}
	})
}
