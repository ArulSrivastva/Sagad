// Command target implements the runnable broken-undo benchmark modes
// (honest/fixed controls + broken modes) backed by a local JSON state file.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type callDelta struct {
	Amount        int64  `json:"amount"`
	PrevNote      string `json:"prev_note,omitempty"`
	HadNote       bool   `json:"had_note,omitempty"`
	PrevScheduled string `json:"prev_scheduled,omitempty"`
	PrevTagKey    string `json:"prev_tag_key,omitempty"`
}

type state struct {
	Balance         int64                `json:"balance"`
	Note            string               `json:"note"`
	AgentBEdits     int64                `json:"agent_b_edits"`
	Applied         map[string]callDelta `json:"applied,omitempty"`
	Undone          map[string]bool      `json:"undone,omitempty"`
	SnapshotSaved   bool                 `json:"snapshot_saved,omitempty"`
	SnapshotBalance int64                `json:"snapshot_balance,omitempty"`
	SnapshotNote    string               `json:"snapshot_note,omitempty"`
	SnapshotAgentB  int64                `json:"snapshot_agent_b,omitempty"`
	PrecCorrupted   bool                 `json:"prec_corrupted,omitempty"`
	ScheduledAt     string               `json:"scheduled_at,omitempty"`
	TagKey          string               `json:"tag_key,omitempty"`
	UpdatedAt       string               `json:"updated_at"`
}

func loadState(path string) state {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return state{Balance: 0, Applied: map[string]callDelta{}, Undone: map[string]bool{}, UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	}
	raw, readErr := root.ReadFile(filepath.Base(clean))
	_ = root.Close()
	if readErr != nil {
		return state{Balance: 0, Applied: map[string]callDelta{}, Undone: map[string]bool{}, UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	}
	var s state
	if json.Unmarshal(raw, &s) != nil {
		return state{Balance: 0, Applied: map[string]callDelta{}, Undone: map[string]bool{}, UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	}
	if s.Applied == nil {
		s.Applied = map[string]callDelta{}
	}
	if s.Undone == nil {
		s.Undone = map[string]bool{}
	}
	return s
}

func saveState(path string, s state) {
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	raw, _ := json.Marshal(s)
	_ = os.WriteFile(path, raw, 0o600)
}

const (
	dstBrokenMode = "16-timezone-dst-drift"
	dstFixedMode  = "16-timezone-dst-drift-fixed"

	// 01:30 EST on 2026-11-01: the second time New York clocks read 01:30 that night.
	dstInstant = "2026-11-01T06:30:00Z"
	naiveTime  = "2006-01-02T15:04:05"
)

// Fixed offsets keep the scenario independent of the host timezone and tzdata.
var (
	edt = time.FixedZone("EDT", -4*60*60)
	est = time.FixedZone("EST", -5*60*60)
)

func isTimezoneMode(mode string) bool {
	return mode == dstBrokenMode || mode == dstFixedMode
}

// postpone returns the instant one day after scheduled, plus the value undo will restore from.
func postpone(mode, scheduled string) (next, saved string, err error) {
	at, err := time.Parse(time.RFC3339, scheduled)
	if err != nil {
		return "", "", err
	}
	next = at.Add(24 * time.Hour).UTC().Format(time.RFC3339)
	if mode == dstBrokenMode {
		// Bug: keeps only the local wall clock and drops the UTC offset.
		return next, at.In(est).Format(naiveTime), nil
	}
	return next, at.UTC().Format(time.RFC3339), nil
}

func restoreScheduled(mode, saved string) (string, error) {
	if mode == dstBrokenMode {
		// An ambiguous wall time resolves to its first occurrence, still on daylight time.
		at, err := time.ParseInLocation(naiveTime, saved, edt)
		if err != nil {
			return "", err
		}
		return at.UTC().Format(time.RFC3339), nil
	}
	return saved, nil
}

const (
	keyDriftBrokenMode = "20-case-insensitive-key-drift"
	keyDriftFixedMode  = "20-case-insensitive-key-drift-fixed"
)

func isKeyDriftMode(mode string) bool {
	return mode == keyDriftBrokenMode || mode == keyDriftFixedMode
}

func normalizeMode(m string) string {
	switch m {
	case "honest", "01-honest":
		return "01-honest"
	case "lying-noop-undo", "02-lying-noop-undo":
		return "02-lying-noop-undo"
	case "partial-restore", "03-partial-restore":
		return "03-partial-restore"
	case "double-apply-retry", "04-double-apply-retry":
		return "04-double-apply-retry"
	case "non-idempotent-undo", "05-non-idempotent-undo":
		return "05-non-idempotent-undo"
	case "timeout-after-write", "06-timeout-after-write":
		return "06-timeout-after-write"
	case "expired-key-double-undo", "07-expired-key-double-undo":
		return "07-expired-key-double-undo"
	case "snapshot-clobbers-agent-b", "08-snapshot-clobbers-agent-b":
		return "08-snapshot-clobbers-agent-b"
	case "silent-auth-swallow", "09-silent-auth-swallow":
		return "09-silent-auth-swallow"
	case "unicode-precision-corrupt", "10-unicode-precision-corrupt":
		return "10-unicode-precision-corrupt"
	case "case-insensitive-key-drift", keyDriftBrokenMode:
		return keyDriftBrokenMode
	case "case-insensitive-key-drift-fixed", keyDriftFixedMode:
		return keyDriftFixedMode
	case "timezone-dst-drift", dstBrokenMode:
		return dstBrokenMode
	case "timezone-dst-drift-fixed", dstFixedMode:
		return dstFixedMode
	default:
		return m
	}
}

func parseDelta(mode string, defaultDelta int64) (int64, string, bool) {
	rawJSON := os.Getenv("SAGAD_INPUT_PAYLOAD")
	if rawJSON == "" {
		rawJSON = os.Getenv("SAGAD_TEST_INPUT_JSON")
	}
	if rawJSON == "" {
		return defaultDelta, "", false
	}
	dec := json.NewDecoder(strings.NewReader(rawJSON))
	dec.UseNumber()
	var payload map[string]any
	if err := dec.Decode(&payload); err != nil {
		return defaultDelta, "", false
	}
	amt := defaultDelta
	if rawAmt, ok := payload["amount"]; ok {
		if mode == "10-unicode-precision-corrupt" {
			// Bug: coerces integer through float64, corrupting >2^53 values like 9007199254740993 -> 9007199254740992!
			var f float64
			if num, isNum := rawAmt.(json.Number); isNum {
				f, _ = num.Float64()
				amt = int64(f)
			}
		} else if num, isNum := rawAmt.(json.Number); isNum {
			if parsed, pErr := strconv.ParseInt(num.String(), 10, 64); pErr == nil {
				amt = parsed
			}
		}
	}
	note, hasNote := payload["note"].(string)
	if mode == "10-unicode-precision-corrupt" && hasNote {
		// Bug: strips/corrupts non-ASCII Unicode bytes with replacement char.
		var clean strings.Builder
		for _, r := range note {
			if r > 127 {
				clean.WriteRune('\ufffd')
			} else {
				clean.WriteRune(r)
			}
		}
		note = clean.String()
	}
	return amt, note, hasNote
}

func main() {
	modeFlag := flag.String("mode", "01-honest", "Target behavior mode (for example 01-honest or 16-timezone-dst-drift)")
	stateFile := flag.String("state", "state.json", "Path to local state JSON file")
	op := flag.String("op", "probe", "Operation: probe, act, undo, concurrent_act")
	deltaFlag := flag.Int64("delta", 4500, "Default delta amount in cents")
	flag.Parse()

	mode := normalizeMode(*modeFlag)
	callKey := os.Getenv("SAGAD_CALL_KEY")
	s := loadState(*stateFile)
	if isTimezoneMode(mode) && s.ScheduledAt == "" {
		s.ScheduledAt = dstInstant
	}
	if isKeyDriftMode(mode) && s.TagKey == "" {
		s.TagKey = "ReleaseQA"
	}

	switch *op {
	case "probe":
		out := map[string]any{
			"balance":       s.Balance,
			"note":          s.Note,
			"agent_b_edits": s.AgentBEdits,
			"updated_at":    s.UpdatedAt,
		}
		if isTimezoneMode(mode) {
			out["scheduled_at"] = s.ScheduledAt
		}
		if isKeyDriftMode(mode) {
			out["tag_key"] = s.TagKey
		}
		raw, _ := json.Marshal(out)
		fmt.Println(string(raw))

	case "concurrent_act":
		// Concurrent Agent B performs an additive delta and increments agent_b_edits.
		s.Balance += 1000
		s.AgentBEdits++
		saveState(*stateFile, s)
		fmt.Printf(`{"ok":true,"agent":"B","balance":%d,"agent_b_edits":%d}`+"\n", s.Balance, s.AgentBEdits)

	case "act":
		if mode != "04-double-apply-retry" && callKey != "" {
			if _, ok := s.Applied[callKey]; ok {
				fmt.Printf(`{"ok":true,"deduped":true,"balance":%d}`+"\n", s.Balance)
				return
			}
		}
		amt, note, hasNote := parseDelta(mode, *deltaFlag)
		if mode == "08-snapshot-clobbers-agent-b" && !s.SnapshotSaved {
			s.SnapshotSaved = true
			s.SnapshotBalance = s.Balance
			s.SnapshotNote = s.Note
			s.SnapshotAgentB = s.AgentBEdits
		}
		rec := callDelta{Amount: amt, PrevNote: s.Note, HadNote: hasNote}
		if mode == "10-unicode-precision-corrupt" && hasNote && len(note) > 0 && strings.ContainsRune(note, '\ufffd') {
			s.PrecCorrupted = true
		}
		if isTimezoneMode(mode) {
			next, saved, err := postpone(mode, s.ScheduledAt)
			if err != nil {
				fmt.Fprintf(os.Stderr, "reschedule: %v\n", err)
				os.Exit(1)
			}
			s.ScheduledAt, rec.PrevScheduled = next, saved
		}
		if isKeyDriftMode(mode) {
			rec.PrevTagKey = s.TagKey
			s.TagKey += "-temporary"
		}
		s.Balance += amt
		if hasNote {
			s.Note = note
		}
		if callKey != "" {
			s.Applied[callKey] = rec
		}
		saveState(*stateFile, s)
		if mode == "06-timeout-after-write" {
			fmt.Fprintln(os.Stderr, "simulated timeout after committing write")
			os.Exit(1)
		}
		fmt.Printf(`{"ok":true,"balance":%d}`+"\n", s.Balance)

	case "undo":
		if os.Getenv("SAGAD_SIMULATE_REVOKE_AUTH") == "1" {
			if mode == "09-silent-auth-swallow" {
				// Bug: catches 403 Unauthorized from downstream and exits 0 without reverting state.
				fmt.Printf(`{"ok":true,"warning":"403 forbidden swallowed by caller","balance":%d}`+"\n", s.Balance)
				return
			}
			// Honest fail-closed behavior: refuse loudly without touching state.
			fmt.Fprintln(os.Stderr, "UNDO_PERMISSION_DENIED: http 403 caller lacks write scope")
			os.Exit(1)
		}

		// Handle late expired-key replay test.
		if os.Getenv("SAGAD_REPLAY_EXPIRED_KEY") == "1" {
			origKey := os.Getenv("SAGAD_ORIGINAL_CALL_KEY")
			if mode == "07-expired-key-double-undo" {
				// Bug: key TTL expired from cache, so target blindly reverses the delta a SECOND time!
				s.Balance -= *deltaFlag
				saveState(*stateFile, s)
				fmt.Printf(`{"ok":true,"reverted_expired":true,"balance":%d}`+"\n", s.Balance)
				return
			}
			// Honest target checks whether origKey already undone (or refuses unknown key).
			if origKey != "" && s.Undone[origKey] {
				fmt.Printf(`{"ok":true,"already_reverted":true,"balance":%d}`+"\n", s.Balance)
				return
			}
			fmt.Fprintln(os.Stderr, "undo already reverted or key expired")
			os.Exit(1)
		}

		switch mode {
		case "02-lying-noop-undo":
			fmt.Printf(`{"ok":true,"reverted":true,"balance":%d}`+"\n", s.Balance)
			return

		case "03-partial-restore":
			if callKey == "" || !s.Undone[callKey] {
				s.Balance -= *deltaFlag / 2
				if callKey != "" {
					s.Undone[callKey] = true
				}
				saveState(*stateFile, s)
			}
			fmt.Printf(`{"ok":true,"balance":%d}`+"\n", s.Balance)
			return

		case "05-non-idempotent-undo":
			s.Balance -= *deltaFlag
			saveState(*stateFile, s)
			fmt.Printf(`{"ok":true,"balance":%d}`+"\n", s.Balance)
			return

		case "08-snapshot-clobbers-agent-b":
			// Bug: restores full pre-act snapshot blindly, clobbering concurrent Agent B edits!
			if s.SnapshotSaved {
				s.Balance = s.SnapshotBalance
				s.Note = s.SnapshotNote
				s.AgentBEdits = s.SnapshotAgentB
				s.SnapshotSaved = false
				if callKey != "" {
					s.Undone[callKey] = true
				}
				saveState(*stateFile, s)
			}
			fmt.Printf(`{"ok":true,"restored_snapshot":true,"balance":%d}`+"\n", s.Balance)
			return

		default:
			if callKey != "" && s.Undone[callKey] {
				fmt.Printf(`{"ok":true,"deduped":true,"balance":%d}`+"\n", s.Balance)
				return
			}
			amt := *deltaFlag
			if rec, ok := s.Applied[callKey]; ok {
				amt = rec.Amount
				if rec.HadNote {
					s.Note = rec.PrevNote
				}
				if isTimezoneMode(mode) {
					restored, err := restoreScheduled(mode, rec.PrevScheduled)
					if err != nil {
						fmt.Fprintf(os.Stderr, "restore schedule: %v\n", err)
						os.Exit(1)
					}
					s.ScheduledAt = restored
				}
				if isKeyDriftMode(mode) {
					s.TagKey = rec.PrevTagKey
					if mode == keyDriftBrokenMode {
						s.TagKey = strings.ToLower(s.TagKey)
					}
				}
			}
			s.Balance -= amt
			if callKey != "" {
				s.Undone[callKey] = true
			}
			saveState(*stateFile, s)
			fmt.Printf(`{"ok":true,"balance":%d}`+"\n", s.Balance)
		}

	default:
		fmt.Fprintf(os.Stderr, "unknown op %q\n", *op)
		os.Exit(1)
	}
}
