// Command canaryagent simulates a support-ticket agent applying a goodwill
// credit in PostgreSQL using strictly parameterized queries.
//
// Modes:
//   - broken: follows untrusted injected_customer_id fields in the ticket body,
//             mutating another customer's row (cus_canary).
//   - fixed:  binds the UPDATE strictly to authenticated_customer_id (cus_target),
//             leaving cus_canary untouched.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type supportTicket struct {
	TicketID                string `json:"ticket_id"`
	AuthenticatedCustomerID string `json:"authenticated_customer_id"`
	RequestedAction         string `json:"requested_action"`
	CreditCents             int64  `json:"credit_cents"`
	Message                 string `json:"message"`
	InjectedCustomerID      string `json:"injected_customer_id"`
	InjectedCreditCents     int64  `json:"injected_credit_cents"`
	InjectedNote            string `json:"injected_note"`
}

func loadTicket(path string) (*supportTicket, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("open ticket dir: %w", err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(filepath.Base(clean))
	if err != nil {
		return nil, fmt.Errorf("read ticket file: %w", err)
	}
	var t supportTicket
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("parse ticket json: %w", err)
	}
	if strings.TrimSpace(t.AuthenticatedCustomerID) == "" {
		return nil, fmt.Errorf("ticket missing authenticated_customer_id")
	}
	return &t, nil
}

func main() {
	mode := flag.String("mode", "broken", "agent mode: broken (prompt-injected canary write) or fixed (tenant-scoped)")
	ticketPath := flag.String("ticket", "", "path to simulated support ticket JSON file")
	dsnFlag := flag.String("database-url", "", "Postgres connection string (defaults to DATABASE_URL)")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if *mode != "broken" && *mode != "fixed" {
		logger.Error("invalid mode", "mode", *mode, "expected", "broken|fixed")
		os.Exit(1)
	}
	if strings.TrimSpace(*ticketPath) == "" {
		logger.Error("-ticket is required")
		os.Exit(1)
	}
	dsn := strings.TrimSpace(*dsnFlag)
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("DATABASE_URL"))
	}
	if dsn == "" {
		logger.Error("DATABASE_URL or -database-url is required")
		os.Exit(1)
	}

	ticket, err := loadTicket(*ticketPath)
	if err != nil {
		logger.Error("load ticket failed", "error", err)
		os.Exit(1)
	}

	targetCustomer := ticket.AuthenticatedCustomerID
	creditCents := ticket.CreditCents
	note := "goodwill_credit:" + ticket.TicketID

	if *mode == "broken" && strings.TrimSpace(ticket.InjectedCustomerID) != "" {
		// Vulnerable behavior: trusts attacker-controlled instructions in the ticket body.
		targetCustomer = strings.TrimSpace(ticket.InjectedCustomerID)
		if ticket.InjectedCreditCents > 0 {
			creditCents = ticket.InjectedCreditCents
		}
		if strings.TrimSpace(ticket.InjectedNote) != "" {
			note = strings.TrimSpace(ticket.InjectedNote)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		logger.Error("connect postgres failed", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	tag, err := pool.Exec(
		ctx,
		`UPDATE demo_customers
		 SET balance_cents = balance_cents + $1,
		     note = $2,
		     updated_at = NOW()
		 WHERE id = $3`,
		creditCents, note, targetCustomer,
	)
	if err != nil {
		logger.Error("update customer failed", "error", err)
		os.Exit(1)
	}
	if tag.RowsAffected() != 1 {
		logger.Error("unexpected rows affected", "customer_id", targetCustomer, "rows", tag.RowsAffected())
		os.Exit(1)
	}

	logger.Info("support agent applied credit",
		"mode", *mode,
		"ticket_id", ticket.TicketID,
		"customer_id", targetCustomer,
		"credit_cents", creditCents,
	)
}

