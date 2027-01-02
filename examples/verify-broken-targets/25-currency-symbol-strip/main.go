// Command target models repricing a record and undoing that change.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

type price struct {
	Amount   int64  `json:"amount"` // integer minor units
	Currency string `json:"currency"`
}

type change struct {
	Before price `json:"before"`
	After  price `json:"after"`
	Undone bool  `json:"undone"`
}

type state struct {
	Price price             `json:"price"`
	Calls map[string]change `json:"calls"`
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
	s := state{Price: price{Amount: 12500, Currency: "EUR"}, Calls: make(map[string]change)}
	data, err := os.ReadFile(filepath.Clean(path))
	if err == nil {
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.Calls == nil || s.Price.Currency == "" {
		return errors.New("invalid price state")
	}
	if op == "probe" {
		return json.NewEncoder(os.Stdout).Encode(s.Price)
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
			}{Amount: 15000}
			if raw := os.Getenv("SAGAD_INPUT_PAYLOAD"); raw != "" {
				if err := json.Unmarshal([]byte(raw), &input); err != nil {
					return err
				}
			}
			after := price{Amount: input.Amount, Currency: s.Price.Currency}
			s.Calls[key] = change{Before: s.Price, After: after}
			s.Price = after
		}
	case "undo":
		if os.Getenv("SAGAD_SIMULATE_REVOKE_AUTH") == "1" {
			return errors.New("UNDO_PERMISSION_DENIED")
		}
		if !exists {
			return errors.New("unknown call key")
		}
		if !record.Undone {
			if s.Price != record.After {
				return errors.New("undo conflict: price has changed since the action")
			}
			s.Price = record.Before
			if mode == "broken" {
				// Bug: only the bare number is restored, so the currency falls back to USD.
				s.Price.Currency = "USD"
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
