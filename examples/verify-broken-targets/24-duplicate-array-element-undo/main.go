// Command target models appending a label to a ticket and undoing that append.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

type insertion struct {
	Index  int    `json:"index"`
	Label  string `json:"label"`
	Undone bool   `json:"undone"`
}

type ticket struct {
	Labels []string `json:"labels"`
}

type state struct {
	Ticket ticket               `json:"ticket"`
	Calls  map[string]insertion `json:"calls"`
}

func main() {
	mode := flag.String("mode", "broken", "broken or fixed")
	path := flag.String("state", "state.json", "local state file")
	op := flag.String("op", "probe", "probe, act, or undo")
	flag.Parse()
	if err := run(*mode, *path, *op); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(mode, path, op string) error {
	if mode != "broken" && mode != "fixed" {
		return fmt.Errorf("unknown mode %q", mode)
	}
	s := state{Ticket: ticket{Labels: []string{"urgent", "review"}}, Calls: make(map[string]insertion)}
	data, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // CLI fixture path argument
	if err == nil {
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.Calls == nil || s.Ticket.Labels == nil {
		return errors.New("invalid ticket state")
	}
	if op == "probe" {
		return json.NewEncoder(os.Stdout).Encode(s.Ticket)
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
			}{Note: "urgent"}
			if raw := os.Getenv("SAGAD_INPUT_PAYLOAD"); raw != "" {
				if err := json.Unmarshal([]byte(raw), &input); err != nil {
					return err
				}
			}
			s.Calls[key] = insertion{Index: len(s.Ticket.Labels), Label: input.Note}
			s.Ticket.Labels = append(s.Ticket.Labels, input.Note)
		}
	case "undo":
		if os.Getenv("SAGAD_SIMULATE_REVOKE_AUTH") == "1" {
			return errors.New("UNDO_PERMISSION_DENIED")
		}
		if !exists {
			return errors.New("unknown call key")
		}
		if !record.Undone {
			labels := s.Ticket.Labels
			if mode == "broken" {
				s.Ticket.Labels = slices.DeleteFunc(labels, func(label string) bool { return label == record.Label })
			} else {
				if record.Index < 0 || record.Index != len(labels)-1 || labels[record.Index] != record.Label {
					return errors.New("undo conflict: appended label has moved or changed")
				}
				s.Ticket.Labels = labels[:record.Index]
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
