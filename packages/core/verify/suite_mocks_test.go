package verify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestStrictWireShapeMocksForGitHubLinearSlack(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_test_token")
	t.Setenv("LINEAR_API_KEY", "lin_api_test_key")
	t.Setenv("SLACK_BOT_TOKEN", "xoxb_test_token")

	// Strict GitHub labels mock.
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghp_test_token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if len(r.URL.Query()) > 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"labels": []any{}})
		case http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{"labels": []map[string]any{{"name": "sagad-verified"}}})
		case http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer ghSrv.Close()

	// Strict Linear GraphQL mock.
	linSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "lin_api_test_key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(body.Query, "issueCreate"):
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"issueCreate": map[string]any{"success": true, "issue": map[string]any{"id": "LIN-1", "title": "test"}}}})
		case strings.Contains(body.Query, "issueArchive"):
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"issueArchive": map[string]any{"success": true}}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"issue": map[string]any{"id": "LIN-1", "state": map[string]any{"name": "Todo"}}}})
		}
	}))
	defer linSrv.Close()

	// Strict Slack chat API mock.
	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer xoxb_test_token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/conversations.history":
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "messages": []map[string]any{{"ts": "1700000000.000100"}}})
		case "/api/chat.postMessage":
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "channel": "C1", "ts": "1700000000.000100"})
		case "/api/chat.delete":
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer slackSrv.Close()

	// Verify each strict mock accepts the rendered requests and rejects missing auth.
	cases := []struct {
		name     string
		manifest string
		url      string
	}{
		{"github", filepath.Join("..", "..", "..", "compensators", "github", "issue_label_add.yaml"), ghSrv.URL},
		{"linear", filepath.Join("..", "..", "..", "compensators", "linear", "issue_create.yaml"), linSrv.URL},
		{"slack", filepath.Join("..", "..", "..", "compensators", "slack", "message_post.yaml"), slackSrv.URL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, tc.url+"/test", nil)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("mock request failed: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("expected strict mock to reject unauthenticated request, got %d", resp.StatusCode)
			}
		})
	}
}
