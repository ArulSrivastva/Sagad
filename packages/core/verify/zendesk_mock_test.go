package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestStrictWireShapeMockForZendeskTicketUpdate(t *testing.T) {
	t.Setenv("ZENDESK_API_TOKEN", "zd_test_token")

	var mu sync.Mutex
	ticketStatus := "open"
	updatedAt := "2026-12-30T10:00:00Z"
	var methods []string
	var authSeen []string

	zdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		auth := r.Header.Get("Authorization")
		authSeen = append(authSeen, auth)
		if auth != "Bearer zd_test_token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/v2/tickets/42.json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		methods = append(methods, r.Method)
		w.Header().Set("Content-Type", "application/json")

		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ticket": map[string]any{
					"id":         42,
					"status":     ticketStatus,
					"updated_at": updatedAt,
				},
			})
		case http.MethodPut:
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			var payload struct {
				Ticket struct {
					Status string `json:"status"`
				} `json:"ticket"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.Ticket.Status == "" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			ticketStatus = payload.Ticket.Status
			updatedAt = "2026-12-30T10:01:00Z"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ticket": map[string]any{
					"id":         42,
					"status":     ticketStatus,
					"updated_at": updatedAt,
				},
			})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer zdSrv.Close()

	client := zdSrv.Client()
	endpoint := zdSrv.URL + "/api/v2/tickets/42.json"

	// 1. Unauthorized request must fail with 401.
	unauthReq, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		t.Fatalf("new unauth request: %v", err)
	}
	unauthResp, err := client.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth request failed: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing auth, got %d", unauthResp.StatusCode)
	}

	// 2. Preflight GET captures prior state ("open").
	preReq, _ := http.NewRequest(http.MethodGet, endpoint, nil)
	preReq.Header.Set("Authorization", "Bearer zd_test_token")
	preResp, err := client.Do(preReq)
	if err != nil {
		t.Fatalf("preflight GET failed: %v", err)
	}
	var preBody struct {
		Ticket struct {
			Status string `json:"status"`
		} `json:"ticket"`
	}
	_ = json.NewDecoder(preResp.Body).Decode(&preBody)
	_ = preResp.Body.Close()
	if preBody.Ticket.Status != "open" {
		t.Fatalf("expected prior status open, got %q", preBody.Ticket.Status)
	}

	// 3. Forward PUT updates status to "solved".
	fwdReq, _ := http.NewRequest(http.MethodPut, endpoint, strings.NewReader(`{"ticket":{"status":"solved"}}`))
	fwdReq.Header.Set("Authorization", "Bearer zd_test_token")
	fwdReq.Header.Set("Content-Type", "application/json")
	fwdResp, err := client.Do(fwdReq)
	if err != nil {
		t.Fatalf("forward PUT failed: %v", err)
	}
	_ = fwdResp.Body.Close()
	if fwdResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on forward PUT, got %d", fwdResp.StatusCode)
	}

	// 4. Compensate PUT restores prior status ("open").
	compReq, _ := http.NewRequest(http.MethodPut, endpoint, strings.NewReader(`{"ticket":{"status":"open"}}`))
	compReq.Header.Set("Authorization", "Bearer zd_test_token")
	compReq.Header.Set("Content-Type", "application/json")
	compResp, err := client.Do(compReq)
	if err != nil {
		t.Fatalf("compensate PUT failed: %v", err)
	}
	_ = compResp.Body.Close()
	if compResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on compensate PUT, got %d", compResp.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	if ticketStatus != "open" {
		t.Fatalf("expected ticket status restored to open, got %q", ticketStatus)
	}
	if len(methods) != 3 || methods[0] != http.MethodGet || methods[1] != http.MethodPut || methods[2] != http.MethodPut {
		t.Fatalf("unexpected method sequence: %v", methods)
	}
}
