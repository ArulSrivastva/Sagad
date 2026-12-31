// Command refundserver exposes a minimal Postgres-backed HTTP refund API used
// by the Sagad post-timeout duplicate-write demo.
//
// Modes:
//   - broken: ignores Idempotency-Key and inserts a new refund row on every POST.
//   - fixed:  persists Idempotency-Key with ON CONFLICT DO NOTHING and returns
//             the original row on retries.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type server struct {
	pool       *pgxpool.Pool
	idempotent bool
}

type refundRequest struct {
	OrderID     string `json:"order_id"`
	AmountCents int64  `json:"amount_cents"`
	Reason      string `json:"reason"`
}

type reverseRequest struct {
	RefundID string `json:"refund_id"`
	Reason   string `json:"reason"`
}

type refundResponse struct {
	RefundID    string `json:"refund_id"`
	OrderID     string `json:"order_id,omitempty"`
	AmountCents int64  `json:"amount_cents,omitempty"`
	Status      string `json:"status"`
	Replayed    bool   `json:"replayed"`
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/orders/{order_id}/refund_state", s.handleRefundState)
	mux.HandleFunc("POST /v1/refunds", s.handleCreateRefund)
	mux.HandleFunc("POST /v1/refunds/reverse", s.handleReverseRefund)
	return mux
}

func (s *server) handleRefundState(w http.ResponseWriter, r *http.Request) {
	orderID := strings.TrimSpace(r.PathValue("order_id"))
	if orderID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "order_id is required"})
		return
	}
	var refundedCents, activeCount int64
	err := s.pool.QueryRow(
		r.Context(),
		`SELECT COALESCE(SUM(amount_cents) FILTER (WHERE status = 'applied'), 0)::bigint,
		        COUNT(*) FILTER (WHERE status = 'applied')::bigint
		 FROM demo_refunds
		 WHERE order_id = $1`,
		orderID,
	).Scan(&refundedCents, &activeCount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{
		"refunded_cents":      refundedCents,
		"active_refund_count": activeCount,
	})
}

func (s *server) handleCreateRefund(w http.ResponseWriter, r *http.Request) {
	var req refundRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	req.OrderID = strings.TrimSpace(req.OrderID)
	req.Reason = strings.TrimSpace(req.Reason)
	if req.OrderID == "" || req.AmountCents <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "order_id and positive amount_cents are required"})
		return
	}
	if req.Reason == "" {
		req.Reason = "customer_refund"
	}

	refundID, err := newRefundID()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate refund id"})
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if !s.idempotent || idemKey == "" {
		// Broken mode: ignores Idempotency-Key and inserts a duplicate refund row.
		var resp refundResponse
		err = s.pool.QueryRow(
			r.Context(),
			`INSERT INTO demo_refunds (id, order_id, amount_cents, reason, status, idempotency_key)
			 VALUES ($1, $2, $3, $4, 'applied', NULL)
			 RETURNING id, order_id, amount_cents, status`,
			refundID, req.OrderID, req.AmountCents, req.Reason,
		).Scan(&resp.RefundID, &resp.OrderID, &resp.AmountCents, &resp.Status)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	// Fixed mode: atomic Postgres idempotency via UNIQUE(idempotency_key).
	var resp refundResponse
	err = s.pool.QueryRow(
		r.Context(),
		`INSERT INTO demo_refunds (id, order_id, amount_cents, reason, status, idempotency_key)
		 VALUES ($1, $2, $3, $4, 'applied', $5)
		 ON CONFLICT (idempotency_key) DO NOTHING
		 RETURNING id, order_id, amount_cents, status`,
		refundID, req.OrderID, req.AmountCents, req.Reason, idemKey,
	).Scan(&resp.RefundID, &resp.OrderID, &resp.AmountCents, &resp.Status)
	if err == nil {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	// Conflict hit: return the original committed refund row without double-writing.
	err = s.pool.QueryRow(
		r.Context(),
		`SELECT id, order_id, amount_cents, status
		 FROM demo_refunds
		 WHERE idempotency_key = $1`,
		idemKey,
	).Scan(&resp.RefundID, &resp.OrderID, &resp.AmountCents, &resp.Status)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	resp.Replayed = true
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleReverseRefund(w http.ResponseWriter, r *http.Request) {
	var req reverseRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	req.RefundID = strings.TrimSpace(req.RefundID)
	if req.RefundID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "refund_id is required"})
		return
	}
	revKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))

	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	// Idempotent replay when the same compensate Idempotency-Key is retried.
	if revKey != "" {
		var existing refundResponse
		qErr := tx.QueryRow(
			r.Context(),
			`SELECT id, status FROM demo_refunds WHERE reverse_idempotency_key = $1`,
			revKey,
		).Scan(&existing.RefundID, &existing.Status)
		if qErr == nil {
			existing.Replayed = true
			if cErr := tx.Commit(r.Context()); cErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": cErr.Error()})
				return
			}
			writeJSON(w, http.StatusOK, existing)
			return
		}
		if !errors.Is(qErr, pgx.ErrNoRows) {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": qErr.Error()})
			return
		}
	}

	var resp refundResponse
	err = tx.QueryRow(
		r.Context(),
		`UPDATE demo_refunds
		 SET status = 'reversed',
		     reverse_idempotency_key = NULLIF($2, ''),
		     reversed_at = NOW()
		 WHERE id = $1 AND status = 'applied'
		 RETURNING id, status`,
		req.RefundID, revKey,
	).Scan(&resp.RefundID, &resp.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "refund already reversed or not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func newRefundID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "ref_" + hex.EncodeToString(b[:]), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18091", "listen address for refund demo server")
	mode := flag.String("mode", "broken", "server behavior mode: broken (duplicate writes) or fixed (idempotent)")
	dsnFlag := flag.String("database-url", "", "Postgres connection string (defaults to DATABASE_URL)")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if *mode != "broken" && *mode != "fixed" {
		logger.Error("invalid mode", "mode", *mode, "expected", "broken|fixed")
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		logger.Error("connect postgres failed", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	srvObj := &server{
		pool:       pool,
		idempotent: *mode == "fixed",
	}
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srvObj.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	logger.Info("refund demo server listening", "addr", *addr, "mode", *mode)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("refund demo server failed", "error", err)
		os.Exit(1)
	}
}

