package verify

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
)

const (
	auth0Origin   = "https://{{ .input.domain }}"
	auth0UserPath = "/api/v2/users/auth0|user_123"
)

type auth0UserServer struct {
	mu          sync.Mutex
	appMetadata map[string]any
	updatedAt   string
	patches     int
	version     int
}

func (s *auth0UserServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer auth0_mgmt_fixture" {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_token"})
		return
	}
	if r.Header.Get("Accept") != "application/json" || r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.URL.Path != auth0UserPath {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		if len(body) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	case http.MethodPatch:
		if r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		var raw map[string]json.RawMessage
		if json.Unmarshal(body, &raw) != nil || len(raw) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		metaRaw, ok := raw["app_metadata"]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var parsedMeta map[string]any
		if json.Unmarshal(metaRaw, &parsedMeta) != nil || parsedMeta == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.patches++
		s.version++
		s.appMetadata = maps.Clone(parsedMeta)
		s.updatedAt = "2027-01-02T12:00:0" + string(rune('0'+s.version)) + "Z"
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"user_id":      "auth0|user_123",
		"app_metadata": s.appMetadata,
		"updated_at":   s.updatedAt,
	})
}

func TestAuth0WireErrors(t *testing.T) {
	srv := &auth0UserServer{
		appMetadata: map[string]any{"plan": "free"},
		updatedAt:   "2027-01-02T12:00:00Z",
	}
	for _, tc := range []struct {
		name, method, path, auth, ctype, body string
		code                                  int
	}{
		{"missing auth", http.MethodGet, auth0UserPath, "", "", "", http.StatusUnauthorized},
		{"wrong path", http.MethodGet, "/api/v2/users/other", "Bearer auth0_mgmt_fixture", "", "", http.StatusNotFound},
		{"bad content type", http.MethodPatch, auth0UserPath, "Bearer auth0_mgmt_fixture", "text/plain", `{"app_metadata":{"plan":"pro"}}`, http.StatusUnsupportedMediaType},
		{"unexpected field", http.MethodPatch, auth0UserPath, "Bearer auth0_mgmt_fixture", "application/json", `{"user_metadata":{"name":"x"}}`, http.StatusBadRequest},
		{"null metadata", http.MethodPatch, auth0UserPath, "Bearer auth0_mgmt_fixture", "application/json", `{"app_metadata":null}`, http.StatusBadRequest},
		{"method not allowed", http.MethodDelete, auth0UserPath, "Bearer auth0_mgmt_fixture", "", "", http.StatusMethodNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			req.Header.Set("Accept", "application/json")
			if tc.ctype != "" {
				req.Header.Set("Content-Type", tc.ctype)
			}
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)
			if w.Code != tc.code {
				t.Fatalf("got %d, want %d", w.Code, tc.code)
			}
		})
	}
}

func loadAuth0Manifest(t *testing.T, targetURL string) *ocs.Manifest {
	t.Helper()
	path := filepath.Join("..", "..", "..", "compensators", "auth0", "user_app_metadata_update.yaml")
	if _, errs := ocs.ValidateFile(path); len(errs) > 0 {
		t.Fatalf("manifest ValidateFile failed: %v", errs)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(raw), auth0Origin+"/api/v2/users/"); got != 3 {
		t.Fatalf("expected 3 operations on %s, got %d", auth0Origin, got)
	}
	m, errs := ocs.ValidateBytes("user_app_metadata_update.yaml", []byte(strings.ReplaceAll(string(raw), auth0Origin, targetURL)))
	if len(errs) > 0 {
		t.Fatalf("manifest ValidateBytes failed: %v", errs)
	}
	return m
}

func TestAuth0AppMetadataRollbackAndStrictCAS(t *testing.T) {
	mBase := loadAuth0Manifest(t, "https://tenant.us.auth0.com")
	if !slices.Contains(mBase.Spec.Audit.RedactFields, "$.headers.Authorization") {
		t.Fatal("authorization header must be redacted")
	}
	if mBase.Spec.Preflight.TimeoutMs <= 0 || mBase.Spec.Forward.TimeoutMs <= 0 || mBase.Spec.Compensate.TimeoutMs <= 0 {
		t.Fatal("explicit positive timeoutMs required on preflight, forward, and compensate")
	}

	for _, tc := range []struct {
		name           string
		externalChange bool
	}{
		{"restores prior app_metadata cleanly", false},
		{"refuses compensate when updated_at drifted externally", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := map[string]any{"plan": "starter", "seats": float64(2)}
			srvState := &auth0UserServer{
				appMetadata: maps.Clone(prior),
				updatedAt:   "2027-01-02T12:00:00Z",
			}
			srv := httptest.NewServer(srvState)
			defer srv.Close()

			manifest := loadAuth0Manifest(t, srv.URL)
			run := runner.NewRunner(runner.MapSecretProvider{
				Values: map[string]string{manifest.Spec.CredentialRef: "auth0_mgmt_fixture"},
			})
			run.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))

			ctx := context.Background()
			vars := runner.TemplateContext{
				Input: map[string]any{
					"domain":       "tenant.us.auth0.com",
					"user_id":      "auth0|user_123",
					"app_metadata": map[string]any{"plan": "enterprise", "seats": float64(10)},
				},
			}

			pre, err := run.RunPreflight(ctx, manifest, vars)
			if err != nil {
				t.Fatalf("preflight failed: %v", err)
			}
			vars.Preflight = pre.Extracted

			fwd, err := run.RunForward(ctx, manifest, vars)
			if err != nil {
				t.Fatalf("forward failed: %v", err)
			}
			vars.Forward = fwd.Extracted

			srvState.mu.Lock()
			if srvState.appMetadata["plan"] != "enterprise" {
				srvState.mu.Unlock()
				t.Fatalf("expected plan=enterprise after forward, got %v", srvState.appMetadata)
			}
			if tc.externalChange {
				srvState.appMetadata["plan"] = "manual_override"
				srvState.updatedAt = "2027-01-02T12:05:00Z"
			}
			srvState.mu.Unlock()

			_, compErr := run.RunCompensate(ctx, manifest, vars)
			srvState.mu.Lock()
			defer srvState.mu.Unlock()

			if tc.externalChange {
				if compErr == nil || srvState.patches != 1 {
					t.Fatalf("expected strict_cas refusal without compensate PATCH, patches=%d err=%v", srvState.patches, compErr)
				}
				return
			}
			if compErr != nil {
				t.Fatalf("compensate failed: %v", compErr)
			}
			if srvState.patches != 2 || !maps.Equal(srvState.appMetadata, prior) {
				t.Fatalf("expected prior app_metadata restored (%v), got patches=%d meta=%v", prior, srvState.patches, srvState.appMetadata)
			}
		})
	}
}
