// Command target models a bulk ticket status update and undoing it page by page.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// pageSize is smaller than the number of tickets, so one bulk update spans two pages.
const pageSize = 3

type ticket struct {
	ID     int    `json:"id"`
	Status string `json:"status"`
}

type change struct {
	Index  int    `json:"index"`
	Before string `json:"before"`
	After  string `json:"after"`
}

type update struct {
	Changes []change `json:"changes"`
	Undone  bool     `json:"undone"`
}

type state struct {
	Tickets []ticket          `json:"tickets"`
	Calls   map[string]update `json:"calls"`
}

type view struct {
	Tickets []ticket `json:"tickets"`
}

func main() {
	mode := flag.String("mode", "broken", "broken or fixed")
	path := flag.String("state", "state.json", "local state file")
	op := flag.String("op", "probe", "probe, act, or undo")
	flag.Parse()
	if err := run(*mode, *path, *op); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// listChanges returns one page of changes and the cursor of the next page, or 0 after the last one.
func listChanges(changes []change, cursor int) ([]change, int) {
	end := cursor + pageSize
	if end >= len(changes) {
		return changes[cursor:], 0
	}
	return changes[cursor:end], end
}

func run(mode, path, op string) error {
	if mode != "broken" && mode != "fixed" {
		return fmt.Errorf("unknown mode %q", mode)
	}
	s := state{
		Tickets: []ticket{{1, "open"}, {2, "pending"}, {3, "open"}, {4, "on_hold"}, {5, "open"}},
		Calls:   make(map[string]update),
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err == nil {
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.Calls == nil || s.Tickets == nil {
		return errors.New("invalid ticket state")
	}
	if op == "probe" {
		return json.NewEncoder(os.Stdout).Encode(view{Tickets: s.Tickets})
	}

	key := os.Getenv("SAGAD_CALL_KEY")
	if op == "undo" && os.Getenv("SAGAD_REPLAY_EXPIRED_KEY") == "1" {
		key = os.Getenv("SAGAD_ORIGINAL_CALL_KEY")
	}
	if key == "" {
		return errors.New("missing SAGAD_CALL_KEY")
	}
	record, exists := s.Calls[key]
	switch op {
	case "act":
		if !exists {
			// The torture cases supply a note, including empty and Unicode strings.
			input := struct {
				Note string `json:"note"`
			}{Note: "closed"}
			if raw := os.Getenv("SAGAD_INPUT_PAYLOAD"); raw != "" {
				if err := json.Unmarshal([]byte(raw), &input); err != nil {
					return err
				}
			}
			for i := range s.Tickets {
				record.Changes = append(record.Changes, change{Index: i, Before: s.Tickets[i].Status, After: input.Note})
				s.Tickets[i].Status = input.Note
			}
			s.Calls[key] = record
		}
	case "undo":
		if os.Getenv("SAGAD_SIMULATE_REVOKE_AUTH") == "1" {
			return errors.New("UNDO_PERMISSION_DENIED")
		}
		if !exists {
			return errors.New("unknown call key")
		}
		if !record.Undone {
			changes, next := listChanges(record.Changes, 0)
			// Bug: broken mode ignores the next-page cursor and treats page 1 as the whole update.
			for mode == "fixed" && next != 0 {
				var page []change
				page, next = listChanges(record.Changes, next)
				changes = append(changes, page...)
			}
			// Check every row before writing any, so a conflict leaves the tickets untouched.
			for _, c := range changes {
				if c.Index < 0 || c.Index >= len(s.Tickets) || s.Tickets[c.Index].Status != c.After {
					return errors.New("undo conflict: a ticket has changed since the action")
				}
			}
			for _, c := range changes {
				s.Tickets[c.Index].Status = c.Before
			}
			record.Undone = true
			s.Calls[key] = record
		}
	default:
		return fmt.Errorf("unknown operation %q", op)
	}

	data, err = json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, `{"ok":true}`)
	return err
}
