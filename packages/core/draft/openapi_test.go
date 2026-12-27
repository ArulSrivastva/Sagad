package draft

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

func TestDraftFromOpenAPI(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, "openapi.yaml")
	specYAML := `
openapi: "3.0.3"
info:
  title: Widgets API
  version: "1.0.0"
servers:
  - url: https://api.widgets.example.com
paths:
  /v1/widgets:
    get:
      operationId: widgets_get
    post:
      operationId: widgets_create
      summary: Create a widget
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                name:
                  type: string
    delete:
      operationId: widgets_delete
`
	if err := os.WriteFile(specPath, []byte(specYAML), 0o600); err != nil {
		t.Fatalf("write spec: %v", err)
	}

	outDir := filepath.Join(dir, "out")
	results, err := DraftFromOpenAPI(specPath, outDir)
	if err != nil {
		t.Fatalf("DraftFromOpenAPI: %v", err)
	}
	if len(results) != 1 || results[0].ToolName != "widgets_create" {
		t.Fatalf("unexpected results: %+v", results)
	}
	if results[0].Reversibility != "reversible" || results[0].PreflightTool != "GET /v1/widgets" || results[0].UndoTool != "DELETE /v1/widgets" {
		t.Fatalf("unexpected pairing: %+v", results[0])
	}
	m, errs := ocs.ValidateFile(results[0].OutputPath)
	if len(errs) > 0 {
		t.Fatalf("drafted OpenAPI manifest invalid: %v", errs)
	}
	if err := ocs.CheckManifestVerified(m); err == nil {
		t.Fatal("expected unverified OpenAPI drafted manifest to fail CheckManifestVerified")
	}
}
