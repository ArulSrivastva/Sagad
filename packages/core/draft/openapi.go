package draft

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"gopkg.in/yaml.v3"
)

type openAPISpec struct {
	Servers []struct {
		URL string `yaml:"url" json:"url"`
	} `yaml:"servers" json:"servers"`
	Paths map[string]map[string]openAPIOperation `yaml:"paths" json:"paths"`
}

type openAPIOperation struct {
	OperationID string `yaml:"operationId" json:"operationId"`
	Summary     string `yaml:"summary" json:"summary"`
	Description string `yaml:"description" json:"description"`
	RequestBody struct {
		Content map[string]struct {
			Schema map[string]any `yaml:"schema" json:"schema"`
		} `yaml:"content" json:"content"`
	} `yaml:"requestBody" json:"requestBody"`
}

// DraftFromOpenAPI parses an OpenAPI 3.0/3.1 YAML/JSON file, pairs mutating
// POST/PUT/PATCH operations with matching GET (preflight) and DELETE (compensate)
// operations, and writes unverified driver:http OCS v0.1 manifests to outDir.
func DraftFromOpenAPI(specPath, outDir string) ([]DraftResult, error) {
	if specPath == "" {
		return nil, fmt.Errorf("draft: openapi spec path is required")
	}
	if outDir == "" {
		return nil, fmt.Errorf("draft: output directory is required")
	}
	clean := filepath.Clean(specPath)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("draft: open openapi dir: %w", err)
	}
	raw, readErr := root.ReadFile(filepath.Base(clean))
	_ = root.Close()
	if readErr != nil {
		return nil, fmt.Errorf("draft: read openapi spec %s: %w", specPath, readErr)
	}

	var spec openAPISpec
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("draft: parse openapi spec: %w", err)
	}
	baseURL := "https://api.example.com"
	if len(spec.Servers) > 0 && strings.TrimSpace(spec.Servers[0].URL) != "" {
		baseURL = strings.TrimRight(strings.TrimSpace(spec.Servers[0].URL), "/")
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, fmt.Errorf("draft: create output dir: %w", err)
	}

	paths := make([]string, 0, len(spec.Paths))
	for p := range spec.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var results []DraftResult
	for _, p := range paths {
		methods := spec.Paths[p]
		_, hasGet := methods["get"]
		if !hasGet {
			_, hasGet = methods["GET"]
		}
		_, hasDelete := methods["delete"]
		if !hasDelete {
			_, hasDelete = methods["DELETE"]
		}

		for methodKey, op := range methods {
			method := strings.ToUpper(methodKey)
			if method != "POST" && method != "PUT" && method != "PATCH" {
				continue
			}
			toolName := op.OperationID
			if toolName == "" {
				toolName = strings.ToLower(method) + "_" + sanitizeFileName(strings.Trim(p, "/"))
			}
			desc := op.Description
			if desc == "" {
				desc = op.Summary
			}
			rev := classifyReversibility(toolName, desc, hasDelete)

			inputSchema := map[string]any{"type": "object", "properties": map[string]any{}}
			if ct, ok := op.RequestBody.Content["application/json"]; ok && len(ct.Schema) > 0 {
				inputSchema = ct.Schema
			}

			m := &ocs.Manifest{
				APIVersion: ocs.APIVersion,
				Kind:       ocs.Kind,
				Metadata: ocs.Metadata{
					Name:        toolName,
					Version:     "0.1.0",
					Description: desc,
					Annotations: map[string]string{
						ocs.AnnotationVerificationStatus: "unverified",
					},
				},
				Spec: ocs.Spec{
					Driver:        ocs.DriverHTTP,
					Reversibility: rev,
					InputSchema:   inputSchema,
					Forward: &ocs.Operation{
						TimeoutMs: 10000,
						Method:    method,
						URL:       baseURL + p,
					},
				},
			}
			dr := DraftResult{
				ToolName:      toolName,
				Reversibility: string(rev),
			}
			if hasGet {
				m.Spec.Preflight = &ocs.Operation{
					TimeoutMs: 10000,
					Method:    "GET",
					URL:       baseURL + p,
				}
				dr.PreflightTool = "GET " + p
			}
			if rev == ocs.ReversibilityReversible && hasDelete {
				m.Spec.Compensate = &ocs.Operation{
					TimeoutMs: 10000,
					Method:    "DELETE",
					URL:       baseURL + p,
				}
				dr.UndoTool = "DELETE " + p
				if hasGet {
					m.Spec.DriftCheck = &ocs.DriftCheck{
						Mode:       "strict_cas",
						Expression: "current.state == forward.state",
					}
				} else {
					m.Spec.DriftCheck = &ocs.DriftCheck{Mode: "none"}
				}
			}
			if rev == ocs.ReversibilityDelayedRecall {
				m.Spec.RecallWindow = "30s"
			}
			if rev == ocs.ReversibilityIrreversible {
				m.Spec.GatePolicy = &ocs.GatePolicy{RequireApproval: true, Timeout: "15m"}
			}

			rawYAML, err := yaml.Marshal(m)
			if err != nil {
				return nil, fmt.Errorf("draft: marshal %s: %w", toolName, err)
			}
			outPath := filepath.Join(outDir, sanitizeFileName(toolName)+".yaml")
			if err := os.WriteFile(outPath, rawYAML, 0o600); err != nil {
				return nil, fmt.Errorf("draft: write %s: %w", outPath, err)
			}
			dr.OutputPath = outPath
			results = append(results, dr)
		}
	}
	return results, nil
}
