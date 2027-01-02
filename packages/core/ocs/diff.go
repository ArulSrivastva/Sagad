package ocs

import (
	"fmt"
	"slices"
	"strings"
)

const (
	// DiffSeverityBreaking flags a manifest change that weakens safety guarantees.
	DiffSeverityBreaking = "breaking"
	// DiffSeveritySafe marks a non-regressive or safety-strengthening manifest change.
	DiffSeveritySafe = "safe"
)

// DiffChange describes a single semantic difference between two OCS manifests.
type DiffChange struct {
	Field    string `json:"field"`
	Kind     string `json:"kind"` // removed, changed, weakened, strengthened, added
	Severity string `json:"severity"`
	OldValue string `json:"old_value,omitempty"`
	NewValue string `json:"new_value,omitempty"`
	Message  string `json:"message"`
}

// ManifestDiff captures semantic and safety differences between two OCS manifests.
type ManifestDiff struct {
	OldName        string       `json:"old_name"`
	NewName        string       `json:"new_name"`
	HasRegressions bool         `json:"has_regressions"`
	Regressions    []DiffChange `json:"regressions,omitempty"`
	Changes        []DiffChange `json:"changes,omitempty"`
}

// ParseManifestFile reads and decodes an OCS YAML manifest without rejecting
// safety regressions such as a removed compensate block.
func ParseManifestFile(path string) (*Manifest, error) {
	raw, err := LoadFile(path)
	if err != nil {
		return nil, err
	}
	m, errs := decodeStrict(path, raw)
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s", errs[0].Error())
	}
	return m, nil
}

func reversibilityRank(r Reversibility) int {
	switch r {
	case ReversibilityReadOnly:
		return 4
	case ReversibilityReversible:
		return 3
	case ReversibilityDelayedRecall:
		return 2
	case ReversibilityIrreversible:
		return 1
	default:
		return 0
	}
}

func driftModeRank(dc *DriftCheck) (mode string, rank int) {
	if dc == nil || strings.TrimSpace(dc.Mode) == "" {
		return "none", 1
	}
	mode = strings.TrimSpace(dc.Mode)
	switch mode {
	case "strict_cas":
		return mode, 3
	case "warn_only":
		return mode, 2
	case "none":
		return mode, 1
	default:
		return mode, 0
	}
}

func redactFieldSet(a *AuditConfig) []string {
	if a == nil || len(a.RedactFields) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(a.RedactFields))
	out := make([]string, 0, len(a.RedactFields))
	for _, f := range a.RedactFields {
		trimmed := strings.TrimSpace(f)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	slices.Sort(out)
	return out
}

// DiffManifests compares oldM and newM and highlights breaking safety regressions.
func DiffManifests(oldM, newM *Manifest) *ManifestDiff {
	diff := &ManifestDiff{
		OldName: oldM.Metadata.Name,
		NewName: newM.Metadata.Name,
	}

	add := func(c DiffChange) {
		diff.Changes = append(diff.Changes, c)
		if c.Severity == DiffSeverityBreaking {
			diff.HasRegressions = true
			diff.Regressions = append(diff.Regressions, c)
		}
	}

	// 1. Reversibility changes.
	if oldM.Spec.Reversibility != newM.Spec.Reversibility {
		oldRank := reversibilityRank(oldM.Spec.Reversibility)
		newRank := reversibilityRank(newM.Spec.Reversibility)
		severity := DiffSeverityBreaking
		kind := "changed"
		if newRank > oldRank {
			severity = DiffSeveritySafe
			kind = "strengthened"
		}
		add(DiffChange{
			Field:    "spec.reversibility",
			Kind:     kind,
			Severity: severity,
			OldValue: string(oldM.Spec.Reversibility),
			NewValue: string(newM.Spec.Reversibility),
			Message:  fmt.Sprintf("reversibility changed from %q to %q", oldM.Spec.Reversibility, newM.Spec.Reversibility),
		})
	}

	// 2. Compensate operation removal/addition.
	if oldM.Spec.Compensate != nil && newM.Spec.Compensate == nil {
		add(DiffChange{
			Field:    "spec.compensate",
			Kind:     "removed",
			Severity: DiffSeverityBreaking,
			OldValue: "present",
			NewValue: "absent",
			Message:  "removed compensate operation",
		})
	} else if oldM.Spec.Compensate == nil && newM.Spec.Compensate != nil {
		add(DiffChange{
			Field:    "spec.compensate",
			Kind:     "added",
			Severity: DiffSeveritySafe,
			OldValue: "absent",
			NewValue: "present",
			Message:  "added compensate operation",
		})
	}

	// 3. driftCheck.mode weakening/strengthening.
	oldMode, oldDriftRank := driftModeRank(oldM.Spec.DriftCheck)
	newMode, newDriftRank := driftModeRank(newM.Spec.DriftCheck)
	if oldMode != newMode {
		severity := DiffSeveritySafe
		kind := "changed"
		if newDriftRank < oldDriftRank {
			severity = DiffSeverityBreaking
			kind = "weakened"
		} else if newDriftRank > oldDriftRank {
			kind = "strengthened"
		}
		add(DiffChange{
			Field:    "spec.driftCheck.mode",
			Kind:     kind,
			Severity: severity,
			OldValue: oldMode,
			NewValue: newMode,
			Message:  fmt.Sprintf("driftCheck.mode changed from %q to %q", oldMode, newMode),
		})
	}

	// 4. audit.redactFields removals/additions.
	oldRedact := redactFieldSet(oldM.Spec.Audit)
	newRedact := redactFieldSet(newM.Spec.Audit)
	var removedRedact, addedRedact []string
	for _, f := range oldRedact {
		if !slices.Contains(newRedact, f) {
			removedRedact = append(removedRedact, f)
		}
	}
	for _, f := range newRedact {
		if !slices.Contains(oldRedact, f) {
			addedRedact = append(addedRedact, f)
		}
	}
	if len(removedRedact) > 0 {
		add(DiffChange{
			Field:    "spec.audit.redactFields",
			Kind:     "removed",
			Severity: DiffSeverityBreaking,
			OldValue: strings.Join(removedRedact, ", "),
			NewValue: strings.Join(newRedact, ", "),
			Message:  fmt.Sprintf("removed audit.redactFields entry(s): %s", strings.Join(removedRedact, ", ")),
		})
	}
	if len(addedRedact) > 0 {
		add(DiffChange{
			Field:    "spec.audit.redactFields",
			Kind:     "added",
			Severity: DiffSeveritySafe,
			OldValue: strings.Join(oldRedact, ", "),
			NewValue: strings.Join(addedRedact, ", "),
			Message:  fmt.Sprintf("added audit.redactFields entry(s): %s", strings.Join(addedRedact, ", ")),
		})
	}

	// 5. Additional guard/gate regressions.
	oldGate := oldM.Spec.GatePolicy != nil && oldM.Spec.GatePolicy.RequireApproval
	newGate := newM.Spec.GatePolicy != nil && newM.Spec.GatePolicy.RequireApproval
	if oldGate != newGate {
		severity := DiffSeveritySafe
		kind := "strengthened"
		if oldGate && !newGate {
			severity = DiffSeverityBreaking
			kind = "weakened"
		}
		add(DiffChange{
			Field:    "spec.gatePolicy.requireApproval",
			Kind:     kind,
			Severity: severity,
			OldValue: fmt.Sprintf("%t", oldGate),
			NewValue: fmt.Sprintf("%t", newGate),
			Message:  fmt.Sprintf("gatePolicy.requireApproval changed from %t to %t", oldGate, newGate),
		})
	}

	if oldM.Metadata.Version != newM.Metadata.Version {
		add(DiffChange{
			Field:    "metadata.version",
			Kind:     "changed",
			Severity: DiffSeveritySafe,
			OldValue: oldM.Metadata.Version,
			NewValue: newM.Metadata.Version,
			Message:  fmt.Sprintf("version changed from %q to %q", oldM.Metadata.Version, newM.Metadata.Version),
		})
	}

	return diff
}

// FormatText renders a human-readable manifest safety diff summary.
func (d *ManifestDiff) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Manifest diff: %s -> %s\n", d.OldName, d.NewName)
	if len(d.Changes) == 0 {
		b.WriteString("No safety or metadata changes detected.\n")
		return b.String()
	}
	for _, c := range d.Changes {
		badge := "SAFE"
		if c.Severity == DiffSeverityBreaking {
			badge = "BREAKING"
		}
		fmt.Fprintf(&b, "  [%s] %s (%s): %s\n", badge, c.Field, c.Kind, c.Message)
	}
	fmt.Fprintf(&b, "Summary: %d change(s), %d breaking regression(s)\n", len(d.Changes), len(d.Regressions))
	return b.String()
}
