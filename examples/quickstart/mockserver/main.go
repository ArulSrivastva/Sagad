// Command mockserver provides an offline wire-compatible mock for Stripe API v1
// and downstream customer email webhooks used by the Sagad 5-minute quickstart.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type customer struct {
	ID      string `json:"id"`
	Balance int64  `json:"balance"`
}

type charge struct {
	ID     string `json:"id"`
	Amount int64  `json:"amount"`
}

type balanceTxn struct {
	ID            string            `json:"id"`
	CustomerID    string            `json:"customer_id"`
	Amount        int64             `json:"amount"`
	Currency      string            `json:"currency"`
	Description   string            `json:"description"`
	EndingBalance int64             `json:"ending_balance"`
	Metadata      map[string]string `json:"metadata"`
	CreatedAt     string            `json:"created_at"`
}

type refundRecord struct {
	ID        string `json:"id"`
	ChargeID  string `json:"charge_id"`
	Amount    int64  `json:"amount"`
	Reason    string `json:"reason"`
	CreatedAt string `json:"created_at"`
}

type emailRecord struct {
	MessageID  string `json:"message_id"`
	CustomerID string `json:"customer_id"`
	Template   string `json:"template"`
	Subject    string `json:"subject"`
	ReceivedAt string `json:"received_at"`
}

type mockState struct {
	mu             sync.Mutex
	customers      map[string]*customer
	charges        map[string]*charge
	idempotency    map[string]any
	balanceTxns    []balanceTxn
	refunds        []refundRecord
	emails         []emailRecord
	uniqueBalances int
	replays        int
}

func newMockState() *mockState {
	return &mockState{
		customers: map[string]*customer{
			"cus_9012": {ID: "cus_9012", Balance: 0},
		},
		charges: map[string]*charge{
			"ch_4401": {ID: "ch_4401", Amount: 120000},
		},
		idempotency: make(map[string]any),
	}
}

func (s *mockState) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /status", s.handleStatus)
	mux.HandleFunc("GET /v1/customers/{id}", s.handleGetCustomer)
	mux.HandleFunc("GET /v1/customers/{id}/balance_transactions", s.handleLookupBalanceTxn)
	mux.HandleFunc("GET /v1/customers/{id}/balance_transactions/{txn_id}", s.handleGetBalanceTxn)
	mux.HandleFunc("POST /v1/customers/{id}/balance_transactions", s.handleBalanceTxn)
	mux.HandleFunc("GET /v1/charges/{id}", s.handleGetCharge)
	mux.HandleFunc("POST /v1/refunds", s.handleCreateRefund)
	mux.HandleFunc("POST /webhook/email", s.handleEmailWebhook)
	mux.HandleFunc("POST /webhooks/email", s.handleEmailWebhook)
	return mux
}

func (s *mockState) handleGetCustomer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.customers[id]
	if !ok {
		c = &customer{ID: id, Balance: 0}
		s.customers[id] = c
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *mockState) handleLookupBalanceTxn(w http.ResponseWriter, r *http.Request) {
	custID := r.PathValue("id")
	// Real Stripe strictly rejects unknown query parameters (e.g. sagad_forward_key).
	allowedParams := map[string]bool{
		"limit":          true,
		"starting_after": true,
		"ending_before":  true,
		"created":        true,
		"invoice":        true,
	}
	for param := range r.URL.Query() {
		if !allowedParams[param] {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": map[string]any{
					"type":    "invalid_request_error",
					"code":    "parameter_unknown",
					"param":   param,
					"message": fmt.Sprintf("Received unknown parameter: %s", param),
				},
			})
			return
		}
	}

	limit := 10
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		if parsed, err := strconv.Atoi(rawLimit); err == nil && parsed > 0 && parsed <= 100 {
			limit = parsed
		}
	}
	startingAfter := r.URL.Query().Get("starting_after")

	s.mu.Lock()
	defer s.mu.Unlock()
	var matched []balanceTxn
	skip := startingAfter != ""
	for _, t := range s.balanceTxns {
		if t.CustomerID != custID {
			continue
		}
		if skip {
			if t.ID == startingAfter {
				skip = false
			}
			continue
		}
		matched = append(matched, t)
	}
	hasMore := false
	if len(matched) > limit {
		hasMore = true
		matched = matched[:limit]
	}
	if matched == nil {
		matched = []balanceTxn{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object":   "list",
		"data":     matched,
		"has_more": hasMore,
	})
}

func (s *mockState) handleGetBalanceTxn(w http.ResponseWriter, r *http.Request) {
	custID := r.PathValue("id")
	txnID := r.PathValue("txn_id")
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.balanceTxns {
		if t.CustomerID == custID && t.ID == txnID {
			writeJSON(w, http.StatusOK, t)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "balance transaction not found"})
}

func (s *mockState) handleBalanceTxn(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read body"})
		return
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid form body"})
		return
	}
	amount, err := strconv.ParseInt(vals.Get("amount"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid amount"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if key != "" {
		if prev, exists := s.idempotency[key]; exists {
			s.replays++
			writeJSON(w, http.StatusOK, prev)
			return
		}
	}
	c, ok := s.customers[id]
	if !ok {
		c = &customer{ID: id, Balance: 0}
		s.customers[id] = c
	}
	meta := map[string]string{"reversed": "false"}
	if origID := vals.Get("metadata[original_balance_txn_id]"); origID != "" {
		meta["original_balance_txn_id"] = origID
		for i := range s.balanceTxns {
			if s.balanceTxns[i].CustomerID == id && s.balanceTxns[i].ID == origID {
				if s.balanceTxns[i].Metadata == nil {
					s.balanceTxns[i].Metadata = map[string]string{}
				}
				if s.balanceTxns[i].Metadata["reversed"] == "true" {
					writeJSON(w, http.StatusConflict, map[string]string{"error": "balance transaction already reversed"})
					return
				}
				s.balanceTxns[i].Metadata["reversed"] = "true"
				break
			}
		}
	}
	if fwdKey := vals.Get("metadata[sagad_forward_key]"); fwdKey != "" {
		meta["sagad_forward_key"] = fwdKey
	}
	if cmpKey := vals.Get("metadata[sagad_compensate_key]"); cmpKey != "" {
		meta["sagad_compensate_key"] = cmpKey
	}
	if cmpKey := vals.Get("metadata[compensate_idempotency_key]"); cmpKey != "" {
		meta["compensate_idempotency_key"] = cmpKey
	}
	c.Balance += amount
	s.uniqueBalances++
	txn := balanceTxn{
		ID:            fmt.Sprintf("cbtxn_%04d", s.uniqueBalances),
		CustomerID:    id,
		Amount:        amount,
		Currency:      vals.Get("currency"),
		Description:   vals.Get("description"),
		EndingBalance: c.Balance,
		Metadata:      meta,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	s.balanceTxns = append(s.balanceTxns, txn)
	if key != "" {
		s.idempotency[key] = txn
	}
	writeJSON(w, http.StatusOK, txn)
}

func (s *mockState) handleGetCharge(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.charges[id]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "charge not found"})
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *mockState) handleCreateRefund(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read body"})
		return
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid form body"})
		return
	}
	amount, err := strconv.ParseInt(vals.Get("amount"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid amount"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if key != "" {
		if prev, exists := s.idempotency[key]; exists {
			s.replays++
			writeJSON(w, http.StatusOK, prev)
			return
		}
	}
	rec := refundRecord{
		ID:        fmt.Sprintf("re_%04d", len(s.refunds)+1),
		ChargeID:  vals.Get("charge"),
		Amount:    amount,
		Reason:    vals.Get("reason"),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	s.refunds = append(s.refunds, rec)
	if key != "" {
		s.idempotency[key] = rec
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *mockState) handleEmailWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read body"})
		return
	}
	var payload struct {
		CustomerID string `json:"customer_id"`
		Template   string `json:"template"`
		Subject    string `json:"subject"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	rec := emailRecord{
		MessageID:  fmt.Sprintf("msg_%04d", len(s.emails)+1),
		CustomerID: payload.CustomerID,
		Template:   payload.Template,
		Subject:    payload.Subject,
		ReceivedAt: time.Now().UTC().Format(time.RFC3339),
	}
	s.emails = append(s.emails, rec)
	writeJSON(w, http.StatusOK, rec)
}

func (s *mockState) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	customers := make(map[string]int64, len(s.customers))
	for id, c := range s.customers {
		customers[id] = c.Balance
	}

	if r.URL.Query().Get("format") == "text" || strings.Contains(r.Header.Get("Accept"), "text/plain") {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		var b strings.Builder
		_, _ = fmt.Fprintf(&b, "Sagad Quickstart Mock Server\n")
		_, _ = fmt.Fprintf(&b, "customers:\n")
		for id, bal := range customers {
			_, _ = fmt.Fprintf(&b, "  %s balance=%d cents\n", id, bal)
		}
		_, _ = fmt.Fprintf(&b, "balance_txns=%d refunds=%d emails=%d idempotent_replays=%d\n",
			len(s.balanceTxns), len(s.refunds), len(s.emails), s.replays)
		_, _ = w.Write([]byte(b.String()))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"customers":            customers,
		"balance_transactions": s.balanceTxns,
		"refunds":              s.refunds,
		"emails":               s.emails,
		"unique_balance_txns":  s.uniqueBalances,
		"idempotent_replays":   s.replays,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	addr := flag.String("addr", ":9999", "listen address for mockserver")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	state := newMockState()
	srv := &http.Server{
		Addr:              *addr,
		Handler:           state.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	logger.Info("mockserver listening", "addr", *addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("mockserver failed", "error", err)
		os.Exit(1)
	}
}
