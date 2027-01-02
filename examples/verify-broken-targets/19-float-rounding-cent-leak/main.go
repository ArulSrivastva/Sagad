// Command target models charging a fee to a balance and undoing that charge.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

type account struct {
	BalanceCents int64 `json:"balance_cents"`
}

type charge struct {
	Before int64 `json:"before"`
	After  int64 `json:"after"`
	Undone bool  `json:"undone"`
}

type state struct {
	Account account           `json:"account"`
	Calls   map[string]charge `json:"calls"`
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
	s := state{Account: account{BalanceCents: 1999}, Calls: make(map[string]charge)}
	data, err := os.ReadFile(filepath.Clean(path))
	if err == nil {
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.Calls == nil {
		return errors.New("invalid account state")
	}
	if op == "probe" {
		return json.NewEncoder(os.Stdout).Encode(s.Account)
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
			// The torture cases supply an amount, including zero, negative, and very large values.
			input := struct {
				Amount int64 `json:"amount"`
			}{Amount: 500}
			if raw := os.Getenv("SAGAD_INPUT_PAYLOAD"); raw != "" {
				if err := json.Unmarshal([]byte(raw), &input); err != nil {
					return err
				}
			}
			after := s.Account.BalanceCents - input.Amount
			s.Calls[key] = charge{Before: s.Account.BalanceCents, After: after}
			s.Account.BalanceCents = after
		}
	case "undo":
		if os.Getenv("SAGAD_SIMULATE_REVOKE_AUTH") == "1" {
			return errors.New("UNDO_PERMISSION_DENIED")
		}
		if !exists {
			return errors.New("unknown call key")
		}
		if !record.Undone {
			if s.Account.BalanceCents != record.After {
				return errors.New("undo conflict: balance has changed since the action")
			}
			s.Account.BalanceCents = record.Before
			if mode == "broken" {
				// Bug: goes through float64 dollars and truncates, so 1999 comes back as 1998.
				dollars := float64(record.Before) / 100
				s.Account.BalanceCents = int64(dollars * 100)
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
