package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestStrictWireShapeMockForSupabaseAuthUserBan(t *testing.T) {
	t.Setenv("SUPABASE_SERVICE_ROLE_KEY", "sb_test_service_role_key")

	const userID = "11111111-2222-3333-4444-555555555555"
	const expectedPath = "/auth/v1/admin/users/" + userID

	var mu sync.Mutex
	var bannedUntil *string
	updatedAt := "2027-01-02T10:00:00Z"
	var methods []string

	sbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		if r.Header.Get("apikey") != "sb_test_service_role_key" ||
			r.Header.Get("Authorization") != "Bearer sb_test_service_role_key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != expectedPath || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		methods = append(methods, r.Method)
		w.Header().Set("Content-Type", "application/json")

		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           userID,
				"banned_until": bannedUntil,
				"updated_at":   updatedAt,
			})
		case http.MethodPut:
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			var payload struct {
				BanDuration string `json:"ban_duration"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.BanDuration == "" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			if payload.BanDuration == "none" {
				bannedUntil = nil
			} else {
				v := "2027-01-03T10:00:00Z"
				bannedUntil = &v
			}
			updatedAt = "2027-01-02T10:01:00Z"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           userID,
				"banned_until": bannedUntil,
				"updated_at":   updatedAt,
			})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer sbSrv.Close()

	client := sbSrv.Client()
	endpoint := sbSrv.URL + expectedPath

	// 1. Missing apikey must fail with 401.
	missingKeyReq, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		t.Fatalf("new missing-apikey request: %v", err)
	}
	missingKeyReq.Header.Set("Authorization", "Bearer sb_test_service_role_key")
	missingKeyResp, err := client.Do(missingKeyReq)
	if err != nil {
		t.Fatalf("missing-apikey request failed: %v", err)
	}
	_ = missingKeyResp.Body.Close()
	if missingKeyResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing apikey, got %d", missingKeyResp.StatusCode)
	}

	// 2. Missing Authorization must fail with 401.
	missingAuthReq, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		t.Fatalf("new missing-auth request: %v", err)
	}
	missingAuthReq.Header.Set("apikey", "sb_test_service_role_key")
	missingAuthResp, err := client.Do(missingAuthReq)
	if err != nil {
		t.Fatalf("missing-auth request failed: %v", err)
	}
	_ = missingAuthResp.Body.Close()
	if missingAuthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing Authorization, got %d", missingAuthResp.StatusCode)
	}

	// 3. Preflight GET captures unbanned prior state.
	preReq, _ := http.NewRequest(http.MethodGet, endpoint, nil)
	preReq.Header.Set("apikey", "sb_test_service_role_key")
	preReq.Header.Set("Authorization", "Bearer sb_test_service_role_key")
	preResp, err := client.Do(preReq)
	if err != nil {
		t.Fatalf("preflight GET failed: %v", err)
	}
	var preBody struct {
		ID          string  `json:"id"`
		BannedUntil *string `json:"banned_until"`
	}
	_ = json.NewDecoder(preResp.Body).Decode(&preBody)
	_ = preResp.Body.Close()
	if preResp.StatusCode != http.StatusOK || preBody.ID != userID || preBody.BannedUntil != nil {
		t.Fatalf("unexpected preflight response: status=%d body=%+v", preResp.StatusCode, preBody)
	}

	// 4. Forward PUT bans the user.
	fwdReq, _ := http.NewRequest(http.MethodPut, endpoint, strings.NewReader(`{"ban_duration":"24h"}`))
	fwdReq.Header.Set("apikey", "sb_test_service_role_key")
	fwdReq.Header.Set("Authorization", "Bearer sb_test_service_role_key")
	fwdReq.Header.Set("Content-Type", "application/json")
	fwdResp, err := client.Do(fwdReq)
	if err != nil {
		t.Fatalf("forward PUT failed: %v", err)
	}
	var fwdBody struct {
		BannedUntil *string `json:"banned_until"`
	}
	_ = json.NewDecoder(fwdResp.Body).Decode(&fwdBody)
	_ = fwdResp.Body.Close()
	if fwdResp.StatusCode != http.StatusOK || fwdBody.BannedUntil == nil {
		t.Fatalf("expected 200 with banned_until set, got status=%d body=%+v", fwdResp.StatusCode, fwdBody)
	}

	// 5. Compensate PUT restores prior state ("none").
	compReq, _ := http.NewRequest(http.MethodPut, endpoint, strings.NewReader(`{"ban_duration":"none"}`))
	compReq.Header.Set("apikey", "sb_test_service_role_key")
	compReq.Header.Set("Authorization", "Bearer sb_test_service_role_key")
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
	if bannedUntil != nil {
		t.Fatalf("expected banned_until restored to nil, got %q", *bannedUntil)
	}
	if len(methods) != 3 || methods[0] != http.MethodGet || methods[1] != http.MethodPut || methods[2] != http.MethodPut {
		t.Fatalf("unexpected method sequence: %v", methods)
	}
}
