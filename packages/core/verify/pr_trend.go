package verify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

// TrendChange classifies how one phase moved between two verify runs.
type TrendChange string

const (
	TrendNewlyFailing TrendChange = "newly failing"
	TrendNewlyFixed   TrendChange = "newly fixed"
	TrendChanged      TrendChange = "changed"
	TrendRemoved      TrendChange = "removed"
	TrendNew          TrendChange = "new"
	TrendUnchanged    TrendChange = "unchanged"
)

// trendEntryPhase is the synthetic phase name used for a suite entry that
// recorded a verdict but no phase report (for example an entry that failed
// before its first phase ran). It keeps that entry visible in the trend.
const trendEntryPhase = "ENTRY_VERDICT"

// trendErrorVerdict is the suite verdict RunSuite records when an entry errors
// before its phases run.
const trendErrorVerdict = "ERROR"

// trendPriority orders rendered rows: regressions first, unchanged last.
var trendPriority = map[TrendChange]int{
	TrendNewlyFailing: 0,
	TrendNewlyFixed:   1,
	TrendChanged:      2,
	TrendRemoved:      3,
	TrendNew:          4,
	TrendUnchanged:    5,
}

// TrendRow is one phase compared between a previous and a current verify run.
// An empty Before means the phase did not exist in the previous run; an empty
// After means it no longer exists in the current one.
type TrendRow struct {
	Target string
	Phase  string
	Before string
	After  string
	Change TrendChange
}

// TrendSnapshot holds the phase statuses of one verify run, keyed by target
// (suite entry name, or the single report's target) and phase name.
type TrendSnapshot struct {
	Targets map[string]map[string]string
}

type trendPhase struct {
	Phase  string `json:"phase"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type trendReport struct {
	ToolName string       `json:"tool_name"`
	Target   string       `json:"target"`
	Name     string       `json:"name"`
	Phases   []trendPhase `json:"phases"`
}

type trendEntry struct {
	Name    string       `json:"name"`
	Verdict string       `json:"verdict"`
	Report  *trendReport `json:"report"`
}

type trendDocument struct {
	SuiteName string       `json:"suite_name"`
	ToolName  string       `json:"tool_name"`
	Target    string       `json:"target"`
	Name      string       `json:"name"`
	Entries   []trendEntry `json:"entries"`
	Phases    []trendPhase `json:"phases"`
}

// LoadTrendSnapshot parses a sagactl verify JSON report into a target/phase
// status snapshot. It accepts a single verify report (`--json`), a suite report
// (`--suite ... --json`, phases nested under `entries[].report.phases`), or a
// JSON array holding either of those.
func LoadTrendSnapshot(data []byte) (*TrendSnapshot, error) {
	snap := &TrendSnapshot{Targets: map[string]map[string]string{}}
	if err := snap.addReportData(bytes.TrimSpace(data), 0); err != nil {
		return nil, err
	}
	if len(snap.Targets) == 0 {
		return nil, fmt.Errorf("verify: report has no phases to compare")
	}
	return snap, nil
}

func (s *TrendSnapshot) addReportData(data []byte, depth int) error {
	if depth > 2 {
		return fmt.Errorf("verify: report nesting is too deep")
	}
	if len(data) == 0 {
		return fmt.Errorf("verify: empty report")
	}
	switch data[0] {
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(data, &items); err != nil {
			return fmt.Errorf("verify: parse report list: %w", err)
		}
		if len(items) == 0 {
			return fmt.Errorf("verify: empty report list")
		}
		for _, item := range items {
			if err := s.addReportData(bytes.TrimSpace(item), depth+1); err != nil {
				return err
			}
		}
		return nil
	case '{':
	default:
		return fmt.Errorf("verify: expected a JSON object or array")
	}
	var doc trendDocument
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("verify: parse report: %w", err)
	}
	if offset := dec.InputOffset(); offset < int64(len(data)) {
		if trailing := strings.TrimSpace(string(data[offset:])); trailing != "" {
			return fmt.Errorf("verify: trailing data after JSON object")
		}
	}
	if len(doc.Entries) > 0 {
		for i, entry := range doc.Entries {
			label := strings.TrimSpace(entry.Name)
			if label == "" {
				label = fmt.Sprintf("entry-%d", i+1)
			}
			label = s.uniqueLabel(label)
			if entry.Report != nil {
				if err := s.addPhases(label, entry.Report.Phases); err != nil {
					return err
				}
				continue
			}
			status := strings.ToUpper(redact.Scrub(strings.TrimSpace(entry.Verdict)))
			if status == "" {
				status = string(StatusUnverified)
			}
			if !isEntryVerdict(status) {
				return fmt.Errorf("verify: target %q has unknown verdict %q", redact.Scrub(label), status)
			}
			if err := s.set(label, trendEntryPhase, status); err != nil {
				return err
			}
		}
		return nil
	}
	if len(doc.Phases) > 0 {
		return s.addPhases(s.uniqueLabel(firstNonEmpty(doc.Target, doc.ToolName, doc.Name, "verify")), doc.Phases)
	}
	return fmt.Errorf("verify: report has no phases")
}

func (s *TrendSnapshot) addPhases(target string, phases []trendPhase) error {
	if len(phases) == 0 {
		return fmt.Errorf("verify: target %q has no phases", redact.Scrub(target))
	}
	for _, phase := range phases {
		name := strings.TrimSpace(phase.Phase)
		if name == "" {
			name = strings.TrimSpace(phase.Name)
		}
		if name == "" {
			return fmt.Errorf("verify: target %q has a phase with no name", redact.Scrub(target))
		}
		status := strings.ToUpper(redact.Scrub(strings.TrimSpace(phase.Status)))
		if status == "" {
			return fmt.Errorf("verify: phase %q of target %q has no status", redact.Scrub(name), redact.Scrub(target))
		}
		if !isPhaseStatus(status) {
			return fmt.Errorf("verify: phase %q of target %q has unknown status %q", redact.Scrub(name), redact.Scrub(target), status)
		}
		if err := s.set(target, name, status); err != nil {
			return err
		}
	}
	return nil
}

// uniqueLabel keeps two suite entries with the same name from collapsing into
// one target, where a later PASS could hide an earlier FAIL.
func (s *TrendSnapshot) uniqueLabel(label string) string {
	if _, exists := s.Targets[label]; !exists {
		return label
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s#%d", label, i)
		if _, exists := s.Targets[candidate]; !exists {
			return candidate
		}
	}
}

func (s *TrendSnapshot) set(target, phase, status string) error {
	if s.Targets[target] == nil {
		s.Targets[target] = map[string]string{}
	}
	if existing, ok := s.Targets[target][phase]; ok && existing != status {
		return fmt.Errorf("verify: target %q reports phase %q twice with %q and %q",
			redact.Scrub(target), redact.Scrub(phase), existing, status)
	}
	s.Targets[target][phase] = status
	return nil
}

// ComputeTrend compares a previous snapshot against the current one and returns
// one row per phase, ordered regressions first. A nil previous snapshot means
// "no previous run": every current phase is reported as new.
func ComputeTrend(prev, cur *TrendSnapshot) []TrendRow {
	if cur == nil {
		return nil
	}
	rows := make([]TrendRow, 0, len(cur.Targets))
	seen := map[string]map[string]bool{}
	for _, target := range sortedMapKeys(cur.Targets) {
		seen[target] = map[string]bool{}
		entryStatus, hasEntry := cur.Targets[target][trendEntryPhase]
		carryForward := hasEntry && prev != nil && hasPhaseReport(prev.Targets[target])
		// The mirror case: the entry only had a verdict last run and now reports
		// phases, so each new phase starts from that verdict. ERROR -> PASS is a
		// recovery, not a set of new phases.
		prevEntryStatus, prevHadEntry := lookupStatus(prev, target, trendEntryPhase)
		recovered := prevHadEntry && !hasPhaseReport(prev.Targets[target])
		for _, phase := range sortedMapKeys(cur.Targets[target]) {
			if phase == trendEntryPhase && carryForward {
				seen[target][phase] = true
				continue
			}
			seen[target][phase] = true
			before, existed := lookupStatus(prev, target, phase)
			if !existed && recovered && phase != trendEntryPhase {
				before, existed = prevEntryStatus, true
			}
			after := cur.Targets[target][phase]
			rows = append(rows, TrendRow{
				Target: target,
				Phase:  phase,
				Before: before,
				After:  after,
				Change: classifyTrend(before, after, existed),
			})
		}
		// An entry that reported phases last run but only a verdict this run
		// (it errored before its first phase) must show as regressions of its
		// previous phases, not as one new row plus a pile of removals.
		if carryForward {
			for _, phase := range sortedMapKeys(prev.Targets[target]) {
				if phase == trendEntryPhase || seen[target][phase] {
					continue
				}
				seen[target][phase] = true
				before := prev.Targets[target][phase]
				rows = append(rows, TrendRow{
					Target: target,
					Phase:  phase,
					Before: before,
					After:  entryStatus,
					Change: classifyTrend(before, entryStatus, true),
				})
			}
		}
	}
	if prev != nil {
		for _, target := range sortedMapKeys(prev.Targets) {
			curHasPhases := hasPhaseReport(cur.Targets[target])
			for _, phase := range sortedMapKeys(prev.Targets[target]) {
				if seen[target][phase] {
					continue
				}
				// A verdict-only previous run is not a "removed" phase once the
				// entry reports phases again; it was carried into those rows.
				if phase == trendEntryPhase && curHasPhases {
					continue
				}
				rows = append(rows, TrendRow{
					Target: target,
					Phase:  phase,
					Before: prev.Targets[target][phase],
					Change: TrendRemoved,
				})
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		pi, pj := trendPriority[rows[i].Change], trendPriority[rows[j].Change]
		if pi != pj {
			return pi < pj
		}
		if rows[i].Target != rows[j].Target {
			return rows[i].Target < rows[j].Target
		}
		return rows[i].Phase < rows[j].Phase
	})
	return rows
}

func classifyTrend(before, after string, existed bool) TrendChange {
	switch {
	case !existed:
		return TrendNew
	case before == after:
		return TrendUnchanged
	case isFailingStatus(before) && after == string(StatusPass):
		return TrendNewlyFixed
	case before == string(StatusPass) && isFailingStatus(after):
		return TrendNewlyFailing
	default:
		return TrendChanged
	}
}

// isPhaseStatus reports whether a status is one the verifier can emit
// (PhaseStatus in types.go). Anything else is rejected rather than compared,
// so a typo or a foreign report cannot invent a transition.
func isPhaseStatus(status string) bool {
	switch status {
	case string(StatusPass), string(StatusFail), string(StatusSkip), string(StatusUnverified):
		return true
	default:
		return false
	}
}

// isEntryVerdict reports whether a suite verdict is one RunSuite can emit.
func isEntryVerdict(verdict string) bool {
	switch verdict {
	case string(StatusPass), string(StatusFail), trendErrorVerdict:
		return true
	default:
		return false
	}
}

// isFailingStatus reports whether a status records a failed or unproven
// rollback. SKIP is neither a pass nor a failure: a move to or from SKIP is
// reported as changed, not as a fix or a regression.
func isFailingStatus(status string) bool {
	// ERROR is the suite verdict RunSuite sets when an entry fails before it
	// can produce phases (suite.go), so a previously passing phase that now
	// carries an ERROR verdict is a regression, not an unrelated change.
	return status == string(StatusFail) || status == string(StatusUnverified) || status == trendErrorVerdict
}

func hasPhaseReport(phases map[string]string) bool {
	for phase := range phases {
		if phase != trendEntryPhase {
			return true
		}
	}
	return false
}

func lookupStatus(snap *TrendSnapshot, target, phase string) (string, bool) {
	if snap == nil {
		return "", false
	}
	phases, ok := snap.Targets[target]
	if !ok {
		return "", false
	}
	status, ok := phases[phase]
	return status, ok
}

// RenderTrendMarkdown renders the delta table that goes into the sticky PR
// comment. It returns an empty string when there are no rows to compare.
func RenderTrendMarkdown(previousLabel string, rows []TrendRow) string {
	if len(rows) == 0 {
		return ""
	}
	counts := map[TrendChange]int{}
	for _, row := range rows {
		counts[row.Change]++
	}
	var b strings.Builder
	b.WriteString("### Sagad Verify Trend\n\n")
	fmt.Fprintf(&b, "Compared with %s: %d newly fixed, %d newly failing, %d changed, %d new, %d removed, %d unchanged.\n\n",
		trendSourceLabel(previousLabel),
		counts[TrendNewlyFixed],
		counts[TrendNewlyFailing],
		counts[TrendChanged],
		counts[TrendNew],
		counts[TrendRemoved],
		counts[TrendUnchanged],
	)
	b.WriteString("| Target | Phase | Before | After | Change |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, row := range rows {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			markdownCell(row.Target),
			markdownCell(row.Phase),
			markdownCell(trendStatusCell(row.Before)),
			markdownCell(trendStatusCell(row.After)),
			row.Change,
		)
	}
	return strings.TrimSpace(b.String())
}

func trendSourceLabel(label string) string {
	label = markdownCell(label)
	if label == "" {
		return "the previous run"
	}
	// A backtick in a file name would close the code span early and let the
	// rest of the name render as Markdown.
	return "`" + strings.ReplaceAll(label, "`", "'") + "`"
}

func trendStatusCell(status string) string {
	if strings.TrimSpace(status) == "" {
		return "absent"
	}
	return status
}

// markdownCell scrubs secrets out of a value and neutralises the characters
// that would break a Markdown table row.
func markdownCell(value string) string {
	cell := strings.TrimSpace(redact.Scrub(value))
	cell = strings.ReplaceAll(cell, `\`, `\\`)
	cell = strings.ReplaceAll(cell, "|", `\|`)
	cell = strings.ReplaceAll(cell, "\r", " ")
	cell = strings.ReplaceAll(cell, "\n", " ")
	return cell
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
