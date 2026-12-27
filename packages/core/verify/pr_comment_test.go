package verify_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func TestPRCommentCreateUpdateStickyAndScanUnverifiedActions(t *testing.T) {
	ws := t.TempDir()
	handlerPath := filepath.Join(ws, "pay.py")
	if err := os.WriteFile(handlerPath, []byte(`import requests
def charge():
    return requests.post("https://api.example.com/charges", json={"amt": 100})
`), 0o600); err != nil {
		t.Fatalf("write pay.py: %v", err)
	}
	flagged := verify.ScanUnverifiedChangedActions(ws, "", []string{"pay.py"})
	if len(flagged) != 1 || !strings.Contains(flagged[0], "pay.py") {
		t.Fatalf("expected pay.py to be flagged as unverified write path, got %v", flagged)
	}

	var (
		mu       sync.Mutex
		comments = map[int64]string{}
		nextID   int64 = 100
		patches  int
		posts    int
	)

	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/issues/42/comments"):
			type item struct {
				ID   int64  `json:"id"`
				Body string `json:"body"`
			}
			out := make([]item, 0, len(comments))
			for id, b := range comments {
				out = append(out, item{ID: id, Body: b})
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/issues/42/comments"):
			posts++
			raw, _ := io.ReadAll(r.Body)
			var payload struct {
				Body string `json:"body"`
			}
			_ = json.Unmarshal(raw, &payload)
			nextID++
			comments[nextID] = payload.Body
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": nextID})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/issues/comments/"):
			patches++
			raw, _ := io.ReadAll(r.Body)
			var payload struct {
				Body string `json:"body"`
			}
			_ = json.Unmarshal(raw, &payload)
			comments[101] = payload.Body
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 101})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghMock.Close()

	body1 := verify.RenderStickyPRComment(verify.PRCommentInput{
		ReportMarkdown:    "### Sagad Verify: FAIL (Bearer sk_test_secret_leak_999)",
		UnverifiedActions: flagged,
	})
	if strings.Contains(body1, "sk_test_secret_leak_999") {
		t.Fatalf("secret leaked in PR comment body:\n%s", body1)
	}

	if err := verify.UpsertGitHubPRComment(context.Background(), ghMock.URL, "ArulSrivastva/Sagad", 42, "ghp_testtoken_1234567890", body1); err != nil {
		t.Fatalf("first UpsertGitHubPRComment: %v", err)
	}
	body2 := verify.RenderStickyPRComment(verify.PRCommentInput{ReportMarkdown: "### Sagad Verify: PASS"})
	if err := verify.UpsertGitHubPRComment(context.Background(), ghMock.URL, "ArulSrivastva/Sagad", 42, "ghp_testtoken_1234567890", body2); err != nil {
		t.Fatalf("second UpsertGitHubPRComment: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if posts != 1 || patches != 1 {
		t.Fatalf("expected 1 POST (create) and 1 PATCH (update sticky comment), got posts=%d patches=%d", posts, patches)
	}
	if !strings.Contains(comments[101], "Sagad Verify: PASS") {
		t.Fatalf("expected sticky comment to be updated in-place, got %q", comments[101])
	}
}
