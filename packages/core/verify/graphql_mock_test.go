package verify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestParseGraphQLResponseDistinguishesErrorsFromSuccess(t *testing.T) {
	t.Run("HTTP 200 with clean data succeeds", func(t *testing.T) {
		resp, err := ParseGraphQLResponse(http.StatusOK, []byte(`{"data":{"order":{"id":"ord_1","status":"active"}}}`))
		if err != nil {
			t.Fatalf("expected clean GraphQL response to succeed, got %v", err)
		}
		if resp == nil || len(resp.Errors) != 0 {
			t.Fatalf("unexpected response: %+v", resp)
		}
	})

	t.Run("HTTP 200 with empty errors array and valid data succeeds", func(t *testing.T) {
		resp, err := ParseGraphQLResponse(http.StatusOK, []byte(`{"data":{"ok":true},"errors":[]}`))
		if err != nil {
			t.Fatalf("expected empty errors array to succeed, got %v", err)
		}
		if resp == nil {
			t.Fatal("expected non-nil response")
		}
	})

	t.Run("HTTP 200 with errors array and null data fails closed", func(t *testing.T) {
		_, err := ParseGraphQLResponse(http.StatusOK, []byte(`{"data":null,"errors":[{"message":"unauthorized undo","path":["restoreOrder"]}]}`))
		if err == nil {
			t.Fatal("expected GraphQL errors[] to fail closed")
		}
		var gqlErr *GraphQLErrorFailure
		if !errors.As(err, &gqlErr) {
			t.Fatalf("expected *GraphQLErrorFailure, got %T: %v", err, err)
		}
		if gqlErr.HasData {
			t.Fatal("expected HasData=false when data is null")
		}
	})

	t.Run("HTTP 200 with partial errors alongside non-null data fails closed", func(t *testing.T) {
		_, err := ParseGraphQLResponse(http.StatusOK, []byte(`{"data":{"restoreOrder":{"id":"ord_1","status":"active"}},"errors":[{"message":"ledger rollback failed","path":["restoreOrder","ledger"]}]}`))
		if err == nil {
			t.Fatal("expected partial GraphQL errors[] to fail closed")
		}
		var gqlErr *GraphQLErrorFailure
		if !errors.As(err, &gqlErr) {
			t.Fatalf("expected *GraphQLErrorFailure, got %T: %v", err, err)
		}
		if !gqlErr.HasData {
			t.Fatal("expected HasData=true for partial GraphQL response")
		}
		if !strings.Contains(err.Error(), "partial graphql errors") {
			t.Fatalf("expected partial graphql errors detail, got %q", err.Error())
		}
	})
}

func newStrictGraphQLMockServer(t *testing.T, expectedAuth string, undoBehavior string) (*httptest.Server, *string) {
	t.Helper()
	var mu sync.Mutex
	orderStatus := "active"
	reqCounter := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		if r.Header.Get("Authorization") != expectedAuth {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"message":"missing or invalid authorization"}]}`))
			return
		}

		var payload GraphQLRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || strings.TrimSpace(payload.Query) == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":[{"message":"invalid GraphQL request payload"}]}`))
			return
		}

		reqCounter++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		switch payload.OperationName {
		case "GetOrder":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"order": map[string]any{
						"id":         "ord_100",
						"status":     orderStatus,
						"request_id": reqCounter,
					},
				},
			})
		case "CancelOrder":
			orderStatus = "cancelled"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"cancelOrder": map[string]any{
						"id":     "ord_100",
						"status": orderStatus,
					},
				},
			})
		case "RestoreOrder":
			switch undoBehavior {
			case "ok":
				orderStatus = "active"
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"restoreOrder": map[string]any{
							"id":     "ord_100",
							"status": orderStatus,
						},
					},
				})
			case "silent_error":
				// HTTP 200 OK with errors[] and state NOT restored.
				fakeSecret := "Bearer " + "gql_secret_token_999"
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": nil,
					"errors": []map[string]any{
						{
							"message": "undo permission denied for " + fakeSecret,
							"path":    []string{"restoreOrder"},
						},
					},
				})
			case "partial_error":
				// HTTP 200 OK with non-null data AND errors[] (partial failure).
				orderStatus = "active"
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"restoreOrder": map[string]any{
							"id":     "ord_100",
							"status": orderStatus,
						},
					},
					"errors": []map[string]any{
						{
							"message": "downstream billing credit failed",
							"path":    []string{"restoreOrder", "billingCredit"},
						},
					},
				})
			default:
				w.WriteHeader(http.StatusInternalServerError)
			}
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": nil,
				"errors": []map[string]any{
					{"message": "unknown operationName: " + payload.OperationName},
				},
			})
		}
	}))
	return srv, &orderStatus
}

func makeGraphQLTestConfig(endpoint, auth string) GraphQLVerifyConfig {
	return GraphQLVerifyConfig{
		ToolName: "orders.cancel",
		Endpoint: endpoint,
		Headers:  map[string]string{"Authorization": auth},
		Probe: GraphQLRequest{
			OperationName: "GetOrder",
			Query:         `query GetOrder($id: ID!) { order(id: $id) { id status request_id } }`,
			Variables:     map[string]any{"id": "ord_100"},
		},
		Forward: GraphQLRequest{
			OperationName: "CancelOrder",
			Query:         `mutation CancelOrder($id: ID!) { cancelOrder(id: $id) { id status } }`,
			Variables:     map[string]any{"id": "ord_100"},
		},
		Compensate: GraphQLRequest{
			OperationName: "RestoreOrder",
			Query:         `mutation RestoreOrder($id: ID!) { restoreOrder(id: $id) { id status } }`,
			Variables:     map[string]any{"id": "ord_100"},
		},
		IgnoreFields: []string{"order.request_id"},
	}
}

func TestVerifyGraphQLPairSuccessfulRollback(t *testing.T) {
	auth := "Bearer " + "gql_test_auth_ok"
	srv, statusPtr := newStrictGraphQLMockServer(t, auth, "ok")
	defer srv.Close()

	cfg := makeGraphQLTestConfig(srv.URL, auth)
	cfg.HTTPClient = srv.Client()

	report, err := VerifyGraphQLPair(context.Background(), cfg)
	if err != nil {
		t.Fatalf("VerifyGraphQLPair returned error: %v", err)
	}
	if !report.AllPassed || report.Passed != 2 || report.Failed != 0 {
		t.Fatalf("expected all 2 phases to pass, got %+v", report)
	}
	for _, p := range report.Phases {
		if p.EffectClass != EffectRestored {
			t.Fatalf("expected phase %s EffectRestored, got %s", p.Phase, p.EffectClass)
		}
	}
	if report.Leftovers != nil {
		t.Fatalf("expected nil leftovers on clean rollback, got %+v", report.Leftovers)
	}
	if *statusPtr != "active" {
		t.Fatalf("expected final order status active, got %q", *statusPtr)
	}
}

func TestVerifyGraphQLPairFailsClosedOnHTTP200ErrorsAndScrubsSecrets(t *testing.T) {
	auth := "Bearer " + "gql_test_auth_err"
	srv, statusPtr := newStrictGraphQLMockServer(t, auth, "silent_error")
	defer srv.Close()

	cfg := makeGraphQLTestConfig(srv.URL, auth)
	cfg.HTTPClient = srv.Client()

	report, err := VerifyGraphQLPair(context.Background(), cfg)
	if err != nil {
		t.Fatalf("VerifyGraphQLPair returned unexpected error: %v", err)
	}
	if report.AllPassed {
		t.Fatal("expected HTTP 200 GraphQL undo error to fail closed")
	}
	if report.Phases[0].Status != StatusFail || report.Phases[0].EffectClass != EffectLeftOver {
		t.Fatalf("expected Phase 1 FAIL[LEFT_OVER], got %+v", report.Phases[0])
	}
	if report.Leftovers == nil || report.Leftovers.ReasonCode != "GRAPHQL_UNDO_ERROR" {
		t.Fatalf("expected GRAPHQL_UNDO_ERROR leftovers report, got %+v", report.Leftovers)
	}
	if len(report.Leftovers.ResidualDiffs) == 0 {
		t.Fatal("expected residual state diff when silent GraphQL undo failed to restore order status")
	}
	rendered := report.FormatTable()
	if strings.Contains(rendered, "gql_secret_token_999") {
		t.Fatalf("expected secret token to be scrubbed from report, got:\n%s", rendered)
	}
	if !strings.Contains(rendered, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in scrubbed report, got:\n%s", rendered)
	}
	if *statusPtr != "cancelled" {
		t.Fatalf("expected order status to remain cancelled after failed undo, got %q", *statusPtr)
	}
}

func TestVerifyGraphQLPairFailsClosedOnPartialGraphQLErrors(t *testing.T) {
	auth := "Bearer " + "gql_test_auth_partial"
	srv, _ := newStrictGraphQLMockServer(t, auth, "partial_error")
	defer srv.Close()

	cfg := makeGraphQLTestConfig(srv.URL, auth)
	cfg.HTTPClient = srv.Client()

	report, err := VerifyGraphQLPair(context.Background(), cfg)
	if err != nil {
		t.Fatalf("VerifyGraphQLPair returned unexpected error: %v", err)
	}
	if report.AllPassed {
		t.Fatal("expected partial GraphQL error (HTTP 200 with data + errors[]) to fail closed as LEFT_OVER")
	}
	if report.Phases[0].Status != StatusFail || report.Phases[0].EffectClass != EffectLeftOver {
		t.Fatalf("expected Phase 1 FAIL[LEFT_OVER], got %+v", report.Phases[0])
	}
	if !strings.Contains(report.Phases[0].Detail, "partial graphql errors") {
		t.Fatalf("expected partial graphql errors detail, got %q", report.Phases[0].Detail)
	}
	if report.Leftovers == nil || report.Leftovers.ReasonCode != "GRAPHQL_UNDO_ERROR" {
		t.Fatalf("expected GRAPHQL_UNDO_ERROR leftovers report, got %+v", report.Leftovers)
	}
}
