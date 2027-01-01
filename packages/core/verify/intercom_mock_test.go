package verify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
)

const contactTags = "/contacts/contact123/tags"

type intercomContact struct {
	mu      sync.Mutex
	tags    []string
	deletes int
}

func (c *intercomContact) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer fixture" {
		w.WriteHeader(401)
		return
	}
	if r.Header.Get("Accept") != "application/json" || r.URL.RawQuery != "" {
		w.WriteHeader(400)
		return
	}
	if r.URL.Path != contactTags && r.URL.Path != contactTags+"/42" {
		w.WriteHeader(404)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || (r.Method != "POST" && len(body) != 0) {
		w.WriteHeader(400)
		return
	}
	switch {
	case r.Method == "GET" && r.URL.Path == contactTags:
		data := make([]map[string]string, 0, len(c.tags))
		for _, id := range c.tags {
			data = append(data, map[string]string{"type": "tag", "id": id})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "list", "data": data})
		return
	case r.Method == "POST" && r.URL.Path == contactTags:
		var payload map[string]string
		if r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(body, &payload) != nil || len(payload) != 1 || payload["id"] != "42" {
			w.WriteHeader(400)
			return
		}
		if !slices.Contains(c.tags, "42") {
			c.tags = append([]string{"42"}, c.tags...)
		}
	case r.Method == "DELETE" && r.URL.Path == contactTags+"/42":
		c.deletes++
		i := slices.Index(c.tags, "42")
		if i < 0 {
			w.WriteHeader(404)
			return
		}
		c.tags = slices.Delete(c.tags, i, i+1)
	default:
		w.WriteHeader(405)
		return
	}
	_, _ = io.WriteString(w, `{"type":"tag","id":"42"}`)
}

func TestIntercomWireErrors(t *testing.T) {
	for _, tc := range []struct {
		method, path, auth, body string
		code                     int
	}{
		{"POST", contactTags, "Bearer fixture", `{"name":"wrong"}`, 400},
		{"GET", contactTags, "Bearer wrong", "", 401},
		{"GET", "/contacts/other/tags", "Bearer fixture", "", 404},
		{"PUT", contactTags, "Bearer fixture", "", 405},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", tc.auth)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		new(intercomContact).ServeHTTP(w, req)
		if w.Code != tc.code {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, w.Code, tc.code)
		}
	}
}

func TestIntercomRollback(t *testing.T) {
	m, errs := ocs.ValidateFile(filepath.Join("..", "..", "..", "compensators", "intercom", "contact_tag_add.yaml"))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if !slices.Contains(m.Spec.Audit.RedactFields, "$.headers.Authorization") {
		t.Fatal("authorization must be redacted")
	}
	for _, tc := range []struct {
		name          string
		before, drift []string
		refuse        bool
	}{
		{"new tag", nil, nil, false},
		{"preserve other tags", []string{"9"}, nil, false},
		{"existing tag", []string{"42"}, nil, true},
		{"original plus unrelated change", []string{"42"}, []string{"42", "9"}, true},
		{"concurrent addition", nil, []string{"42", "8"}, true},
		{"unordered response", []string{"9"}, []string{"9", "42"}, false},
		{"removed externally", []string{"9"}, []string{"9"}, true},
		{"changed externally", nil, []string{"7"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &intercomContact{tags: slices.Clone(tc.before)}
			srv := httptest.NewServer(c)
			defer srv.Close()
			manifest := cloneManifestWithTarget(m, srv.URL)
			run := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{m.Spec.CredentialRef: "fixture"}})
			run.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
			ctx := context.Background()
			vars := runner.TemplateContext{Input: map[string]any{"contact_id": "contact123", "tag_id": "42"}}
			pre, err := run.RunPreflight(ctx, manifest, vars)
			if err != nil {
				t.Fatal(err)
			}
			vars.Preflight = pre.Extracted
			forward, err := run.RunForward(ctx, manifest, vars)
			if err != nil {
				t.Fatal(err)
			}
			vars.Forward = forward.Extracted
			c.mu.Lock()
			if !slices.Contains(c.tags, "42") {
				t.Error("forward did not attach tag")
			}
			if tc.drift != nil {
				c.tags = slices.Clone(tc.drift)
			}
			c.mu.Unlock()
			_, err = run.RunCompensate(ctx, manifest, vars)
			c.mu.Lock()
			defer c.mu.Unlock()
			if tc.refuse {
				if err == nil || c.deletes != 0 {
					t.Fatalf("unsafe rollback: deletes=%d err=%v", c.deletes, err)
				}
			} else if err != nil || c.deletes != 1 || !slices.Equal(c.tags, tc.before) {
				t.Fatalf("rollback tags=%v err=%v", c.tags, err)
			}
		})
	}
}
