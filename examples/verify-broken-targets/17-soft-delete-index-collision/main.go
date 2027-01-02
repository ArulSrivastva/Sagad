// Command target models creating a user with a unique email and undoing that signup.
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

type user struct {
	ID        int    `json:"id"`
	Email     string `json:"email"`
	DeletedAt string `json:"deleted_at,omitempty"`
}

type signup struct {
	ID     int    `json:"id"`
	Email  string `json:"email"`
	Undone bool   `json:"undone"`
}

type state struct {
	Users  []user            `json:"users"`
	NextID int               `json:"next_id"`
	Calls  map[string]signup `json:"calls"`
}

type view struct {
	LiveUsers []string `json:"live_users"`
	// TakenEmails is the unique index: a signup with one of these addresses is refused.
	TakenEmails []string `json:"taken_emails"`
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
	s := state{Users: []user{{ID: 1, Email: "grace@example.com"}}, NextID: 2, Calls: make(map[string]signup)}
	data, err := os.ReadFile(filepath.Clean(path))
	if err == nil {
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.Calls == nil || s.Users == nil {
		return errors.New("invalid user state")
	}
	if op == "probe" {
		v := view{LiveUsers: []string{}, TakenEmails: []string{}}
		for _, u := range s.Users {
			if u.DeletedAt == "" {
				v.LiveUsers = append(v.LiveUsers, u.Email)
			}
			v.TakenEmails = append(v.TakenEmails, u.Email)
		}
		return json.NewEncoder(os.Stdout).Encode(v)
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
			}{Note: "ada"}
			if raw := os.Getenv("SAGAD_INPUT_PAYLOAD"); raw != "" {
				if err := json.Unmarshal([]byte(raw), &input); err != nil {
					return err
				}
			}
			email := input.Note + "@example.com"
			// The unique index covers every row, including soft-deleted ones.
			if slices.ContainsFunc(s.Users, func(u user) bool { return u.Email == email }) {
				return fmt.Errorf("unique violation: email %q is already taken", email)
			}
			s.Calls[key] = signup{ID: s.NextID, Email: email}
			s.Users = append(s.Users, user{ID: s.NextID, Email: email})
			s.NextID++
		}
	case "undo":
		if os.Getenv("SAGAD_SIMULATE_REVOKE_AUTH") == "1" {
			return errors.New("UNDO_PERMISSION_DENIED")
		}
		if !exists {
			return errors.New("unknown call key")
		}
		if !record.Undone {
			i := slices.IndexFunc(s.Users, func(u user) bool { return u.ID == record.ID })
			if i < 0 || s.Users[i].Email != record.Email || s.Users[i].DeletedAt != "" {
				return errors.New("undo conflict: user has changed since the action")
			}
			if mode == "broken" {
				// Bug: soft delete leaves the row, so its email stays in the unique index.
				s.Users[i].DeletedAt = "2026-01-01T00:00:00Z"
			} else {
				s.Users = slices.Delete(s.Users, i, i+1)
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
