// Command target models replacing a text note and undoing that replacement.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type note struct {
	Text string `json:"text"`
}

type replacement struct {
	Before string `json:"before"`
	After  string `json:"after"`
	Undone bool   `json:"undone"`
}

type state struct {
	Note  note                   `json:"note"`
	Calls map[string]replacement `json:"calls"`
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

func run(mode, path, op string) error {
	if mode != "broken" && mode != "fixed" {
		return fmt.Errorf("unknown mode %q", mode)
	}
	s := state{Note: note{Text: "  Call the customer back on Monday.\n"}, Calls: make(map[string]replacement)}
	data, err := os.ReadFile(filepath.Clean(path))
	if err == nil {
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.Calls == nil {
		return errors.New("invalid note state")
	}
	if op == "probe" {
		// The text is a JSON string, so its leading and trailing whitespace stays visible.
		return json.NewEncoder(os.Stdout).Encode(s.Note)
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
			// The torture cases supply a note, including empty, blank, and Unicode strings.
			input := struct {
				Note string `json:"note"`
			}{Note: "Issue resolved."}
			if raw := os.Getenv("SAGAD_INPUT_PAYLOAD"); raw != "" {
				if err := json.Unmarshal([]byte(raw), &input); err != nil {
					return err
				}
			}
			s.Calls[key] = replacement{Before: s.Note.Text, After: input.Note}
			s.Note.Text = input.Note
		}
	case "undo":
		if os.Getenv("SAGAD_SIMULATE_REVOKE_AUTH") == "1" {
			return errors.New("UNDO_PERMISSION_DENIED")
		}
		if !exists {
			return errors.New("unknown call key")
		}
		if !record.Undone {
			if s.Note.Text != record.After {
				return errors.New("undo conflict: note has changed since the action")
			}
			s.Note.Text = record.Before
			if mode == "broken" {
				// Bug: trims the prior text, dropping its leading and trailing whitespace.
				s.Note.Text = strings.TrimSpace(record.Before)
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
