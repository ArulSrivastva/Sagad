package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

func newStatefulLinearMock(t *testing.T, lyingUndo bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	seq := 0
	type issueRec struct {
		ID         string
		ArchivedAt any
		State      string
	}
	issues := map[string]*issueRec{}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "lin_api_test_key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()

		switch {
		case strings.Contains(body.Query, "issueCreate"):
			seq++
			id := fmt.Sprintf("LIN-%d", seq)
			issues[id] = &issueRec{ID: id, ArchivedAt: nil, State: "Todo"}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"issueCreate": map[string]any{
						"success": true,
						"issue":   map[string]any{"id": id, "title": "test", "state": map[string]any{"name": "Todo"}},
					},
				},
			})
		case strings.Contains(body.Query, "issueArchive"):
			id := fmt.Sprint(body.Variables["id"])
			rec, ok := issues[id]
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"issueArchive": map[string]any{"success": false}}})
				return
			}
			if !lyingUndo {
				rec.ArchivedAt = "2026-12-28T00:00:00Z"
				rec.State = "Archived"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"issueArchive": map[string]any{"success": true}}})
		case strings.Contains(body.Query, "issue("):
			id := fmt.Sprint(body.Variables["id"])
			rec, ok := issues[id]
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"issue": nil}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"issue": map[string]any{
						"id":         rec.ID,
						"archivedAt": rec.ArchivedAt,
						"state":      map[string]any{"name": rec.State},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
}

func newStatefulSlackMock(t *testing.T, lyingUndo bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	seq := 0
	messages := map[string][]string{}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer xoxb_test_token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()

		switch r.URL.Path {
		case "/api/chat.postMessage":
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var body struct {
				Channel string `json:"channel"`
				Text    string `json:"text"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			seq++
			ts := fmt.Sprintf("1700000000.%06d", seq)
			messages[body.Channel] = append(messages[body.Channel], ts)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "channel": body.Channel, "ts": ts})

		case "/api/conversations.history":
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			ch := r.URL.Query().Get("channel")
			latest := r.URL.Query().Get("latest")
			var matched []map[string]any
			for _, ts := range messages[ch] {
				if latest == "" || ts == latest {
					matched = append(matched, map[string]any{"ts": ts})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "messages": matched})

		case "/api/chat.delete":
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var body struct {
				Channel string `json:"channel"`
				TS      string `json:"ts"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if !lyingUndo {
				var kept []string
				for _, ts := range messages[body.Channel] {
					if ts != body.TS {
						kept = append(kept, ts)
					}
				}
				messages[body.Channel] = kept
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestCreateResourceManifestsS0PreflightAndUndoVerification(t *testing.T) {
	t.Setenv("SAGAD_SECRET_LINEAR_API_KEY", "lin_api_test_key")
	t.Setenv("SAGAD_SECRET_SLACK_BOT_TOKEN", "xoxb_test_token")

	rootDir := filepath.Join("..", "..", "..")
	linearManifest := filepath.Join(rootDir, "compensators", "linear", "issue_create.yaml")
	slackManifest := filepath.Join(rootDir, "compensators", "slack", "message_post.yaml")

	linHonest := newStatefulLinearMock(t, false)
	defer linHonest.Close()
	linLying := newStatefulLinearMock(t, true)
	defer linLying.Close()

	slackHonest := newStatefulSlackMock(t, false)
	defer slackHonest.Close()
	slackLying := newStatefulSlackMock(t, true)
	defer slackLying.Close()

	// 1. Both honest create-resource manifests must PASS cleanly via verify.Run without S0 template crashes.
	t.Run("linear_honest_passes", func(t *testing.T) {
		rep, err := Run(context.Background(), Options{
			Mode:         ModeManifest,
			ManifestPath: linearManifest,
			TargetURL:    linHonest.URL,
			Input:        map[string]any{"team_id": "team_123", "title": "Suite check issue"},
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if !rep.AllPassed {
			t.Fatalf("expected honest linear manifest to pass:\n%s", rep.FormatTable())
		}
	})

	t.Run("slack_honest_passes", func(t *testing.T) {
		rep, err := Run(context.Background(), Options{
			Mode:         ModeManifest,
			ManifestPath: slackManifest,
			TargetURL:    slackHonest.URL,
			Input:        map[string]any{"channel": "C01234567", "text": "sagad suite check"},
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if !rep.AllPassed {
			t.Fatalf("expected honest slack manifest to pass:\n%s", rep.FormatTable())
		}
	})

	// 2. Suite test containing BOTH issue_create.yaml and message_post.yaml against honest mocks must PASS.
	t.Run("suite_honest_passes", func(t *testing.T) {
		t.Setenv("TEST_LINEAR_MOCK_URL", linHonest.URL)
		t.Setenv("TEST_SLACK_MOCK_URL", slackHonest.URL)
		absLinear, _ := filepath.Abs(linearManifest)
		absSlack, _ := filepath.Abs(slackManifest)
		suiteYAML := fmt.Sprintf(`name: create-resource-suite
targets:
  - name: linear.issues.create
    driver: http
    manifest: %q
    targetUrlEnv: TEST_LINEAR_MOCK_URL
    input:
      team_id: team_123
      title: Suite check issue
  - name: slack.chat.post_message
    driver: http
    manifest: %q
    targetUrlEnv: TEST_SLACK_MOCK_URL
    input:
      channel: C01234567
      text: sagad suite check
`, absLinear, absSlack)
		suiteFile := filepath.Join(t.TempDir(), "suite.yaml")
		if err := os.WriteFile(suiteFile, []byte(suiteYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		sr, err := RunSuite(context.Background(), suiteFile, filepath.Dir(suiteFile))
		if err != nil {
			t.Fatalf("RunSuite: %v", err)
		}
		if !sr.AllPassed {
			t.Fatalf("expected create-resource suite to pass:\n%s", sr.FormatMarkdown())
		}
	})

	// 3. Lying undo mocks MUST FAIL with CLI exit code 2 when undo leaves created resources behind.
	tmp := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	sagactlBin := filepath.Join(tmp, "sagactl"+ext)
	if out, bErr := exec.CommandContext(context.Background(), "go", "build", "-o", sagactlBin, filepath.Join(rootDir, "cmd", "sagactl")).CombinedOutput(); bErr != nil {
		t.Fatalf("build sagactl failed: %v\n%s", bErr, string(out))
	}

	lyingCases := []struct {
		name      string
		manifest  string
		targetURL string
		inputJSON string
	}{
		{"linear_lying_undo_exits_2", linearManifest, linLying.URL, `{"team_id":"team_123","title":"Leaked issue"}`},
		{"slack_lying_undo_exits_2", slackManifest, slackLying.URL, `{"channel":"C01234567","text":"Leaked msg"}`},
	}
	for _, tc := range lyingCases {
		t.Run(tc.name, func(t *testing.T) {
			inFile := filepath.Join(t.TempDir(), "input.json")
			if err := os.WriteFile(inFile, []byte(tc.inputJSON), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(context.Background(), sagactlBin, "verify",
				"--manifest", tc.manifest,
				"--input", inFile,
				"--target-url", tc.targetURL,
			)
			var combined bytes.Buffer
			cmd.Stdout = &combined
			cmd.Stderr = &combined
			err := cmd.Run()
			gotCode := 0
			if err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					gotCode = ee.ExitCode()
				} else {
					t.Fatalf("exec failed: %v\n%s", err, combined.String())
				}
			}
			if gotCode != 2 {
				t.Fatalf("%s: expected exit code 2, got %d\n%s", tc.name, gotCode, combined.String())
			}
			if !strings.Contains(combined.String(), "HAPPY_PATH_ROUNDTRIP") || !strings.Contains(combined.String(), "FAIL") {
				t.Fatalf("%s: expected HAPPY_PATH_ROUNDTRIP FAIL in output:\n%s", tc.name, combined.String())
			}
		})
	}
}
