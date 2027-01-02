package verify

import (
	"errors"
	"fmt"
	"strings"
)

// ValidPhases returns the canonical list of all known verification fault phases
// in deterministic order.
func ValidPhases() []PhaseName {
	return []PhaseName{
		PhaseHappyPathRoundtrip,
		PhaseIdempotentUndoRepeat,
		PhaseClientRetryDedup,
		PhaseMidForwardTimeout,
		PhaseConcurrentDriftCAS,
		PhaseMidCompensateRecovery,
		PhaseGuardOrGateBoundary,
		PhaseLateUndoReplay,
		PhaseOddInputsAndChains,
		PhaseConcurrentAgentSurvival,
		PhaseMidflightPermissionRevoke,
	}
}

// ValidPhaseNames returns the canonical valid fault phase names as strings.
func ValidPhaseNames() []string {
	phases := ValidPhases()
	out := make([]string, len(phases))
	for i, p := range phases {
		out[i] = string(p)
	}
	return out
}

func validPhaseSet() map[PhaseName]struct{} {
	phases := ValidPhases()
	set := make(map[PhaseName]struct{}, len(phases))
	for _, p := range phases {
		set[p] = struct{}{}
	}
	return set
}

func formatValidPhases() string {
	return strings.Join(ValidPhaseNames(), ", ")
}

// ParsePhaseFlags parses repeatable and/or comma-separated phase name flag values,
// normalizes case and surrounding whitespace, deduplicates, and validates every
// name against ValidPhases.
func ParsePhaseFlags(raw []string) ([]PhaseName, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	valid := validPhaseSet()
	seen := make(map[PhaseName]struct{})
	var parsed []PhaseName
	var unknown []string

	for _, entry := range raw {
		entryCount := 0
		for _, part := range strings.Split(entry, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			entryCount++
			canonical := PhaseName(strings.ToUpper(trimmed))
			if _, ok := valid[canonical]; !ok {
				unknown = append(unknown, fmt.Sprintf("%q", trimmed))
				continue
			}
			if _, dup := seen[canonical]; !dup {
				seen[canonical] = struct{}{}
				parsed = append(parsed, canonical)
			}
		}
		if entryCount == 0 {
			return nil, fmt.Errorf("verify: empty phase name; valid phases: %s", formatValidPhases())
		}
	}
	if len(unknown) > 0 {
		if len(unknown) == 1 {
			return nil, fmt.Errorf("verify: unknown phase %s; valid phases: %s", unknown[0], formatValidPhases())
		}
		return nil, fmt.Errorf("verify: unknown phases %s; valid phases: %s", strings.Join(unknown, ", "), formatValidPhases())
	}
	return parsed, nil
}

// PhaseFilter determines which fault verification phases execute during a run.
type PhaseFilter struct {
	include map[PhaseName]struct{}
	exclude map[PhaseName]struct{}
	active  bool
}

// NewPhaseFilter validates filterPhases (--filter-phase) and skipPhases
// (--skip-phase) against the canonical phase list and ensures at least one
// canonical phase remains runnable.
func NewPhaseFilter(filterPhases, skipPhases []PhaseName) (*PhaseFilter, error) {
	if len(filterPhases) == 0 && len(skipPhases) == 0 {
		return &PhaseFilter{}, nil
	}
	valid := validPhaseSet()
	normalize := func(in []PhaseName) (map[PhaseName]struct{}, error) {
		if len(in) == 0 {
			return nil, nil
		}
		out := make(map[PhaseName]struct{}, len(in))
		var unknown []string
		for _, p := range in {
			trimmed := strings.TrimSpace(string(p))
			if trimmed == "" {
				return nil, fmt.Errorf("verify: empty phase name; valid phases: %s", formatValidPhases())
			}
			canonical := PhaseName(strings.ToUpper(trimmed))
			if _, ok := valid[canonical]; !ok {
				unknown = append(unknown, fmt.Sprintf("%q", trimmed))
				continue
			}
			out[canonical] = struct{}{}
		}
		if len(unknown) > 0 {
			if len(unknown) == 1 {
				return nil, fmt.Errorf("verify: unknown phase %s; valid phases: %s", unknown[0], formatValidPhases())
			}
			return nil, fmt.Errorf("verify: unknown phases %s; valid phases: %s", strings.Join(unknown, ", "), formatValidPhases())
		}
		return out, nil
	}

	inc, err := normalize(filterPhases)
	if err != nil {
		return nil, err
	}
	exc, err := normalize(skipPhases)
	if err != nil {
		return nil, err
	}

	pf := &PhaseFilter{
		include: inc,
		exclude: exc,
		active:  len(inc) > 0 || len(exc) > 0,
	}

	remaining := 0
	for _, p := range ValidPhases() {
		if pf.ShouldRun(p) {
			remaining++
		}
	}
	if remaining == 0 {
		return nil, errors.New("verify: phase filter excludes all phases (--filter-phase and --skip-phase leave no phases to run)")
	}
	return pf, nil
}

// Active reports whether any include or skip phase constraint is configured.
func (f *PhaseFilter) Active() bool {
	return f != nil && f.active
}

// ShouldRun reports whether the given fault phase should execute.
func (f *PhaseFilter) ShouldRun(phase PhaseName) bool {
	if f == nil || !f.active {
		return true
	}
	if _, skipped := f.exclude[phase]; skipped {
		return false
	}
	if len(f.include) > 0 {
		_, included := f.include[phase]
		return included
	}
	return true
}

func (f *PhaseFilter) hasAny(phases []PhaseName) bool {
	if !f.Active() {
		return true
	}
	for _, p := range phases {
		if f.ShouldRun(p) {
			return true
		}
	}
	return false
}

func appendPhaseIfSelected(report *Report, pf *PhaseFilter, name PhaseName, fn func() (PhaseStatus, string, string, string)) bool {
	if !pf.ShouldRun(name) {
		return false
	}
	report.Phases = append(report.Phases, runTimedPhase(name, fn))
	return true
}
