package verify_test

import (
	"context"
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

func TestVerifyExtractSchemaDrift(t *testing.T) {
	const preflight = `{"name":"old","version":1,"tags":[]}`
	tests := []struct {
		name string
		get  string // GET response, with %s for the current name
		put  string // PUT response
		want []string
	}{
		{name: "no drift, empty list ignored", get: preflight, put: `{"id":"r1"}`},
		{name: "null list ignored", get: `{"name":"old","version":1,"tags":null}`, put: `{"id":"r1"}`},
		{
			name: "preflight field renamed",
			get:  `{"name":"old","revision":1,"tags":[]}`,
			put:  `{"id":"r1"}`,
			want: []string{`preflight.extract.version ($.version): path "$.version" missing key "version"`},
		},
		{
			name: "preflight field retyped",
			get:  `{"name":"old","version":"1","tags":[]}`,
			put:  `{"id":"r1"}`,
			want: []string{"preflight.extract.version ($.version): expected number, found string"},
		},
		{
			name: "forward and compensate responses drift",
			get:  preflight,
			put:  `{"identifier":"r1"}`,
			want: []string{
				`compensate.extract.id ($.id): path "$.id" missing key "id"`,
				`forward.extract.id ($.id): path "$.id" missing key "id"`,
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			name := "old"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet {
					_, _ = io.WriteString(w, strings.Replace(tc.get, `"old"`, `"`+name+`"`, 1))
					return
				}
				body, _ := io.ReadAll(r.Body)
				name = string(body)
				_, _ = io.WriteString(w, tc.put)
			}))
			defer srv.Close()

			manifest := filepath.Join(t.TempDir(), "rename.yaml")
			if err := os.WriteFile(manifest, []byte(`apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: demo.rename
  version: 0.1.0
spec:
  reversibility: reversible
  driver: http
  inputSchema:
    type: object
  preflight:
    timeoutMs: 3000
    method: GET
    url: "`+srv.URL+`/r"
    extract:
      name: "$.name"
      version: "$.version"
      first_tag: "$.tags[0].id"
    extractTypes:
      version: number
  forward:
    timeoutMs: 3000
    method: PUT
    url: "`+srv.URL+`/r"
    bodyTemplate: "new"
    extract:
      id: "$.id"
  compensate:
    timeoutMs: 3000
    method: PUT
    url: "`+srv.URL+`/r"
    bodyTemplate: "{{ .preflight.name }}"
    extract:
      id: "$.id"
`), 0o600); err != nil {
				t.Fatal(err)
			}

			report, err := verify.Run(context.Background(), verify.Options{
				ManifestPath: manifest,
				FilterPhases: []verify.PhaseName{verify.PhaseHappyPathRoundtrip},
			})
			if err != nil {
				t.Fatal(err)
			}
			last := report.Phases[len(report.Phases)-1]
			if len(tc.want) == 0 {
				if !report.AllPassed || last.Phase == verify.PhaseExtractSchemaDrift {
					t.Fatalf("expected a clean run, got %s", report.FormatTable())
				}
				return
			}
			if report.AllPassed || last.Phase != verify.PhaseExtractSchemaDrift || last.Status != verify.StatusFail {
				t.Fatalf("expected a failing drift check, got %s", report.FormatTable())
			}
			if got := strings.Join(tc.want, "; "); last.Detail != got {
				t.Fatalf("detail = %q, want %q", last.Detail, got)
			}
		})
	}
}
