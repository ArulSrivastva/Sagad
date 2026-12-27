// Package leftovers builds plain-English post-rollback Leftovers Reports
// whenever a rollback leaves residual target mutations, hits permission denial,
// or follows an irreversible action with declared external side effects.
package leftovers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"text/template"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// ResidualItem records one un-reverted field or mutation left on a target system.
type ResidualItem struct {
	Path string `json:"path"`
	Want string `json:"want"`
	Got  string `json:"got"`
}

// DeclaredSideEffect renders an irreversible side effect declared in OCS metadata.
type DeclaredSideEffect struct {
	Kind                 string `json:"kind"`
	Description          string `json:"description"`
	SuggestedRemediation string `json:"suggested_remediation,omitempty"`
	DraftMessage         string `json:"draft_message,omitempty"`
}

// Report summarizes undone state, residual leftovers, and human remediation steps.
type Report struct {
	Target          string               `json:"target"`
	ReasonCode      string               `json:"reason_code,omitempty"`
	Undone          []string             `json:"undone,omitempty"`
	ResidualDiffs   []ResidualItem       `json:"residual_diffs,omitempty"`
	SideEffects     []DeclaredSideEffect `json:"side_effects,omitempty"`
	Recommendations []string             `json:"recommendations,omitempty"`
}

// IsEmpty returns true when nothing was left over or needs human remediation.
func (r *Report) IsEmpty() bool {
	if r == nil {
		return true
	}
	return len(r.ResidualDiffs) == 0 && len(r.SideEffects) == 0 && r.ReasonCode == ""
}

// BuildDeclaredSideEffects converts OCS LeftoverDeclaration entries into rendered
// secret-scrubbed DeclaredSideEffect records using template input variables.
func BuildDeclaredSideEffects(decls []ocs.LeftoverDeclaration, input map[string]any) []DeclaredSideEffect {
	if len(decls) == 0 {
		return nil
	}
	out := make([]DeclaredSideEffect, 0, len(decls))
	data := map[string]any{"input": input}
	for _, d := range decls {
		draft := ""
		if d.DraftTemplate != "" {
			if t, err := template.New("draft").Option("missingkey=zero").Parse(d.DraftTemplate); err == nil {
				var buf bytes.Buffer
				if err := t.Execute(&buf, data); err == nil {
					draft = redact.Scrub(strings.TrimSpace(buf.String()))
				}
			}
		}
		out = append(out, DeclaredSideEffect{
			Kind:                 redact.Scrub(d.Kind),
			Description:          redact.Scrub(d.Description),
			SuggestedRemediation: redact.Scrub(d.SuggestedRemediation),
			DraftMessage:         draft,
		})
	}
	return out
}

// FormatText renders a plain-English, strictly secret-scrubbed Leftovers Report.
func (r *Report) FormatText() string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Leftovers Report: %s", redact.Scrub(r.Target))
	if r.ReasonCode != "" {
		fmt.Fprintf(&b, " (reason=%s)", redact.Scrub(r.ReasonCode))
	}
	b.WriteByte('\n')

	b.WriteString("  What was undone:\n")
	if len(r.Undone) == 0 {
		b.WriteString("    - (none confirmed)\n")
	} else {
		for _, u := range r.Undone {
			fmt.Fprintf(&b, "    - %s\n", redact.Scrub(u))
		}
	}

	b.WriteString("  What is left over:\n")
	if len(r.ResidualDiffs) == 0 && len(r.SideEffects) == 0 {
		b.WriteString("    - (none)\n")
	}
	for _, d := range r.ResidualDiffs {
		fmt.Fprintf(&b, "    - Residual %s: expected %s, still %s\n",
			redact.Scrub(d.Path), redact.Scrub(d.Want), redact.Scrub(d.Got))
	}
	for _, s := range r.SideEffects {
		fmt.Fprintf(&b, "    - [%s] %s\n", s.Kind, s.Description)
		if s.DraftMessage != "" {
			fmt.Fprintf(&b, "      Draft follow-up: %s\n", s.DraftMessage)
		}
	}

	if len(r.Recommendations) > 0 || len(r.SideEffects) > 0 {
		b.WriteString("  Recommended human action:\n")
		for _, rec := range r.Recommendations {
			fmt.Fprintf(&b, "    - %s\n", redact.Scrub(rec))
		}
		for _, s := range r.SideEffects {
			if s.SuggestedRemediation != "" {
				fmt.Fprintf(&b, "    - %s\n", s.SuggestedRemediation)
			}
		}
	}
	return redact.Scrub(b.String())
}

// FormatMarkdown renders a Markdown version of the Leftovers Report.
func (r *Report) FormatMarkdown() string {
	return "```text\n" + strings.TrimRight(r.FormatText(), "\n") + "\n```\n"
}

// FormatJSON returns indented JSON redacted with redact.ScrubBytes.
func (r *Report) FormatJSON() ([]byte, error) {
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return redact.ScrubBytes(raw), nil
}
