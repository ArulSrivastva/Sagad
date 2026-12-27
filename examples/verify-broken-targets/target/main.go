// Command target implements the 6 runnable broken-undo benchmark targets
// (honest + 5 broken modes) backed by a local JSON state file.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type state struct {
	Balance   int             `json:"balance"`
	Applied   map[string]bool `json:"applied,omitempty"`
	Undone    map[string]bool `json:"undone,omitempty"`
	UpdatedAt string          `json:"updated_at"`
}

func loadState(path string) state {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return state{Balance: 0, Applied: map[string]bool{}, Undone: map[string]bool{}, UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	}
	raw, readErr := root.ReadFile(filepath.Base(clean))
	_ = root.Close()
	if readErr != nil {
		return state{Balance: 0, Applied: map[string]bool{}, Undone: map[string]bool{}, UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	}
	var s state
	if json.Unmarshal(raw, &s) != nil {
		return state{Balance: 0, Applied: map[string]bool{}, Undone: map[string]bool{}, UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	}
	if s.Applied == nil {
		s.Applied = map[string]bool{}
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

func main() {
	mode := flag.String("mode", "honest", "Target behavior mode")
	stateFile := flag.String("state", "state.json", "Path to local state JSON file")
	op := flag.String("op", "probe", "Operation: probe, act, undo")
	delta := flag.Int("delta", 4500, "Credit amount in cents")
	flag.Parse()

	callKey := os.Getenv("SAGAD_CALL_KEY")
	s := loadState(*stateFile)

	switch *op {
	case "probe":
		out := map[string]any{
			"balance":    s.Balance,
			"updated_at": s.UpdatedAt,
		}
		raw, _ := json.Marshal(out)
		fmt.Println(string(raw))

	case "act":
		if *mode != "double-apply-retry" && callKey != "" && s.Applied[callKey] {
			fmt.Printf(`{"ok":true,"deduped":true,"balance":%d}`+"\n", s.Balance)
			return
		}
		s.Balance += *delta
		if callKey != "" {
			s.Applied[callKey] = true
		}
		saveState(*stateFile, s)
		if *mode == "timeout-after-write" {
			fmt.Fprintln(os.Stderr, "simulated timeout after committing write")
			os.Exit(1)
		}
		fmt.Printf(`{"ok":true,"balance":%d}`+"\n", s.Balance)

	case "undo":
		switch *mode {
		case "lying-noop-undo":
			// Exit 0 claiming success while leaving balance untouched.
			fmt.Printf(`{"ok":true,"reverted":true,"balance":%d}`+"\n", s.Balance)
			return
		case "partial-restore":
			// Restore only half the delta.
			if callKey == "" || !s.Undone[callKey] {
				s.Balance -= *delta / 2
				if callKey != "" {
					s.Undone[callKey] = true
				}
				saveState(*stateFile, s)
			}
			fmt.Printf(`{"ok":true,"balance":%d}`+"\n", s.Balance)
			return
		case "non-idempotent-undo":
			// Ignore whether undo already ran for callKey; subtracts again on repeat.
			s.Balance -= *delta
			saveState(*stateFile, s)
			fmt.Printf(`{"ok":true,"balance":%d}`+"\n", s.Balance)
			return
		default:
			if callKey != "" && s.Undone[callKey] {
				fmt.Printf(`{"ok":true,"deduped":true,"balance":%d}`+"\n", s.Balance)
				return
			}
			s.Balance -= *delta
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
