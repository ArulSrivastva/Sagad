package ocs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"text/template/parse"
	"time"

	"github.com/ArulSrivastva/Sagad/schemas"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaID = "https://sagad.io/schemas/ocs-v0.1.json"

var (
	compiledOnce   sync.Once
	compiledSchema *jsonschema.Schema
	compileErr     error

	whereClauseRe = regexp.MustCompile(`(?i)\bwhere\b`)
)

// allowedTemplateFuncs defines the exact sandbox allowlist for OCS templates.
var allowedTemplateFuncs = map[string]any{
	"urlquery": func(string) string { return "" },
	"json":     func(any) string { return "" },
	"printf":   func(string, ...any) string { return "" },
}

// forbiddenTemplateBuiltins explicitly blocks Go template builtins that could
// enable indirect invocation or unsafe introspection even if parsed.
var forbiddenTemplateBuiltins = map[string]bool{
	"call": true,
	"html": true,
	"js":   true,
}

func loadCompiledSchema() (*jsonschema.Schema, error) {
	compiledOnce.Do(func() {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.OCSV01))
		if err != nil {
			compileErr = fmt.Errorf("ocs: unmarshal embedded schema: %w", err)
			return
		}
		c := jsonschema.NewCompiler()
		if err := c.AddResource(schemaID, doc); err != nil {
			compileErr = fmt.Errorf("ocs: add embedded schema resource: %w", err)
			return
		}
		compiledSchema, compileErr = c.Compile(schemaID)
	})
	return compiledSchema, compileErr
}

// ValidateFile loads and validates an OCS v0.1 manifest from disk.
func ValidateFile(path string) (*Manifest, []ValidationError) {
	raw, err := LoadFile(path)
	if err != nil {
		return nil, []ValidationError{{
			File:    path,
			Code:    CodeYAMLParse,
			Message: err.Error(),
		}}
	}
	return ValidateBytes(path, raw)
}

// ValidateBytes runs the two-stage OCS v0.1 validation pipeline:
// Stage 1: strict YAML decoding (KnownFields), OCS JSON Schema Draft 2020-12,
//
//	and spec.inputSchema Draft 2020-12 compilation.
//
// Stage 2: 8 static security and semantic lints.
func ValidateBytes(file string, raw []byte) (*Manifest, []ValidationError) {
	var errs []ValidationError

	// Stage 1a: strict YAML decoding to catch unknown fields early.
	manifest, decodeErrs := decodeStrict(file, raw)
	if len(decodeErrs) > 0 {
		return nil, decodeErrs
	}

	// Stage 1b: validate normalized YAML against embedded OCS v0.1 schema.
	schema, err := loadCompiledSchema()
	if err != nil {
		return nil, []ValidationError{{
			File:    file,
			Code:    CodeSchemaValidation,
			Message: err.Error(),
		}}
	}

	genericDoc, err := parseGenericYAML(raw)
	if err != nil {
		return nil, []ValidationError{{
			File:    file,
			Code:    CodeYAMLParse,
			Message: err.Error(),
		}}
	}

	if err := schema.Validate(genericDoc); err != nil {
		errs = append(errs, ValidationError{
			File:    file,
			Code:    CodeSchemaValidation,
			Message: err.Error(),
		})
	}

	// Stage 1c: compile spec.inputSchema as a valid JSON Schema Draft 2020-12 document.
	if manifest.Spec.InputSchema != nil {
		if err := validateInputSchema(manifest.Spec.InputSchema); err != nil {
			errs = append(errs, ValidationError{
				File:    file,
				Code:    CodeInvalidInputSchema,
				Field:   "spec.inputSchema",
				Message: err.Error(),
			})
		}
	}

	// Stage 2: static security & semantic lints.
	errs = append(errs, runStaticLints(file, manifest)...)

	if len(errs) > 0 {
		return manifest, errs
	}
	return manifest, nil
}

func validateInputSchema(inputSchema map[string]any) error {
	b, err := json.Marshal(inputSchema)
	if err != nil {
		return fmt.Errorf("marshal inputSchema: %w", err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("parse inputSchema JSON: %w", err)
	}
	c := jsonschema.NewCompiler()
	const inputID = "https://sagad.io/schemas/inline-input-schema.json"
	if err := c.AddResource(inputID, doc); err != nil {
		return fmt.Errorf("register inputSchema: %w", err)
	}
	if _, err := c.Compile(inputID); err != nil {
		return fmt.Errorf("compile inputSchema: %w", err)
	}
	return nil
}

func runStaticLints(file string, m *Manifest) []ValidationError {
	var errs []ValidationError

	ops := []struct {
		name string
		op   *Operation
	}{
		{"preflight", m.Spec.Preflight},
		{"forward", m.Spec.Forward},
		{"compensate", m.Spec.Compensate},
	}

	// Lint 6: READ_ONLY_MUTATION_FIELDS
	if m.Spec.Reversibility == ReversibilityReadOnly {
		if m.Spec.Compensate != nil {
			errs = append(errs, ValidationError{
				File:    file,
				Code:    CodeReadOnlyMutation,
				Field:   "spec.compensate",
				Message: "read_only manifests must not define spec.compensate",
			})
		}
		if m.Spec.RecallWindow != "" {
			errs = append(errs, ValidationError{
				File:    file,
				Code:    CodeReadOnlyMutation,
				Field:   "spec.recallWindow",
				Message: "read_only manifests must not define spec.recallWindow",
			})
		}
	}

	// Lint 7: RETRY_BACKOFF_INVERSION
	if rp := m.Spec.RetryPolicy; rp != nil && rp.BaseBackoffMs > 0 && rp.MaxBackoffMs > 0 {
		if rp.MaxBackoffMs < rp.BaseBackoffMs {
			errs = append(errs, ValidationError{
				File:    file,
				Code:    CodeRetryBackoffInversion,
				Field:   "spec.retryPolicy",
				Message: fmt.Sprintf("maxBackoffMs (%d) must be >= baseBackoffMs (%d)", rp.MaxBackoffMs, rp.BaseBackoffMs),
			})
		}
	}

	redactedHeaders := collectRedactedHeaders(m.Spec.Audit)

	for _, item := range ops {
		if item.op == nil {
			continue
		}
		prefix := "spec." + item.name
		op := item.op

		for key := range op.ExtractTypes {
			if _, ok := op.Extract[key]; !ok {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeExtractTypesInvalid,
					Field:   prefix + ".extractTypes." + key,
					Message: "extractTypes names a key that extract does not declare",
				})
			}
		}

		switch m.Spec.Driver {
		case DriverPostgres:
			// Lint 2: DRIVER_OPERATION_MISMATCH
			if strings.TrimSpace(op.SQL) == "" {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeDriverOpMismatch,
					Field:   prefix + ".sql",
					Message: "postgres driver operations must specify non-empty sql",
				})
			}
			if op.Method != "" || op.URL != "" {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeDriverOpMismatch,
					Field:   prefix,
					Message: "postgres driver operations must not set method or url",
				})
			}
			// Lint 1: SQL_TEMPLATE_INTERPOLATION
			if strings.Contains(op.SQL, "{{") || strings.Contains(op.SQL, "}}") {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeSQLTemplateInterpolate,
					Field:   prefix + ".sql",
					Message: "postgres sql must use parameterized placeholders ($1, $2), never template interpolation",
				})
			}

		case DriverHTTP:
			// Lint 2: DRIVER_OPERATION_MISMATCH
			if strings.TrimSpace(op.Method) == "" || strings.TrimSpace(op.URL) == "" {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeDriverOpMismatch,
					Field:   prefix,
					Message: "http driver operations must specify both method and url",
				})
			}
			if op.SQL != "" {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeDriverOpMismatch,
					Field:   prefix + ".sql",
					Message: "http driver operations must not set sql",
				})
			}
			// Lint 3: HTTP_URL_SCHEME
			if op.URL != "" && !strings.HasPrefix(op.URL, "https://") && !strings.HasPrefix(op.URL, "http://") {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeHTTPURLScheme,
					Field:   prefix + ".url",
					Message: fmt.Sprintf("http driver url must start with https:// or http://, got %q", op.URL),
				})
			}

		case DriverMCP:
			hasStdio := strings.TrimSpace(op.Command) != ""
			hasHTTP := strings.TrimSpace(op.ServerURL) != "" || strings.TrimSpace(op.URL) != ""
			if hasStdio && hasHTTP {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeDriverOpMismatch,
					Field:   prefix + ".command",
					Message: "mcp driver operations must specify exactly one transport: command/args (stdio) or serverUrl (Streamable HTTP), not both",
				})
			}
			if !hasStdio && !hasHTTP {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeDriverOpMismatch,
					Field:   prefix + ".serverUrl",
					Message: "mcp driver operations must specify serverUrl (Streamable HTTP) or command (stdio)",
				})
			}
			if !hasStdio && (len(op.Args) > 0 || len(op.Env) > 0) {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeDriverOpMismatch,
					Field:   prefix + ".args",
					Message: "mcp args/env require command (stdio transport)",
				})
			}
			if strings.TrimSpace(op.ToolName) == "" {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeDriverOpMismatch,
					Field:   prefix + ".toolName",
					Message: "mcp driver operations must specify toolName",
				})
			}
			if op.SQL != "" {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeDriverOpMismatch,
					Field:   prefix + ".sql",
					Message: "mcp driver operations must not set sql",
				})
			}
			if op.ServerURL != "" && !strings.HasPrefix(op.ServerURL, "https://") && !strings.HasPrefix(op.ServerURL, "http://") {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeHTTPURLScheme,
					Field:   prefix + ".serverUrl",
					Message: fmt.Sprintf("mcp serverUrl must start with https:// or http://, got %q", op.ServerURL),
				})
			}
		}

		if op.ServerURL != "" {
			if err := checkTemplateSandbox(prefix+".serverUrl", op.ServerURL); err != nil {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeTemplateSandbox,
					Field:   prefix + ".serverUrl",
					Message: err.Error(),
				})
			}
		}
		if op.Command != "" {
			if err := checkTemplateSandbox(prefix+".command", op.Command); err != nil {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeTemplateSandbox,
					Field:   prefix + ".command",
					Message: err.Error(),
				})
			}
		}
		for i, arg := range op.Args {
			if err := checkTemplateSandbox(prefix+".args", arg); err != nil {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeTemplateSandbox,
					Field:   fmt.Sprintf("%s.args[%d]", prefix, i),
					Message: err.Error(),
				})
			}
		}
		for k, v := range op.Env {
			if err := checkTemplateSandbox(prefix+".env."+k, v); err != nil {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeTemplateSandbox,
					Field:   prefix + ".env." + k,
					Message: err.Error(),
				})
			}
		}
		if op.ArgumentsTemplate != "" {
			if err := checkTemplateSandbox(prefix+".argumentsTemplate", op.ArgumentsTemplate); err != nil {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeTemplateSandbox,
					Field:   prefix + ".argumentsTemplate",
					Message: err.Error(),
				})
			}
		}

		// Lint 4: TEMPLATE_SANDBOX_VIOLATION (url, bodyTemplate, headers)
		if op.URL != "" {
			if err := checkTemplateSandbox(prefix+".url", op.URL); err != nil {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeTemplateSandbox,
					Field:   prefix + ".url",
					Message: err.Error(),
				})
			}
		}
		if op.BodyTemplate != "" {
			if err := checkTemplateSandbox(prefix+".bodyTemplate", op.BodyTemplate); err != nil {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeTemplateSandbox,
					Field:   prefix + ".bodyTemplate",
					Message: err.Error(),
				})
			}
		}
		for headerName, headerVal := range op.Headers {
			field := fmt.Sprintf("%s.headers.%s", prefix, headerName)
			if err := checkTemplateSandbox(field, headerVal); err != nil {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeTemplateSandbox,
					Field:   field,
					Message: err.Error(),
				})
			}
			// Lint 5: SECRET_REDACTION_REQUIRED
			if strings.Contains(headerVal, ".secret.") {
				if !redactedHeaders[strings.ToLower(headerName)] {
					errs = append(errs, ValidationError{
						File:    file,
						Code:    CodeSecretRedaction,
						Field:   field,
						Message: fmt.Sprintf("header %q references .secret. and must be listed in spec.audit.redactFields as \"$.headers.%s\"", headerName, headerName),
					})
				}
			}
		}
	}

	// Lint 8: DRIFT_CHECK_INCOMPLETE
	if m.Spec.DriftCheck != nil && m.Spec.DriftCheck.Mode == "strict_cas" {
		switch m.Spec.Driver {
		case DriverHTTP:
			if strings.TrimSpace(m.Spec.DriftCheck.Expression) == "" {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeDriftCheckIncomplete,
					Field:   "spec.driftCheck.expression",
					Message: "strict_cas mode on http driver requires a non-empty expression",
				})
			}
		case DriverPostgres:
			if m.Spec.Compensate == nil || !whereClauseRe.MatchString(m.Spec.Compensate.SQL) {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeDriftCheckIncomplete,
					Field:   "spec.compensate.sql",
					Message: "strict_cas mode on postgres driver requires compensate.sql to include a WHERE clause",
				})
			}
		}
	}

	// Lint 9: REVERSIBILITY_GUARD_INVALID
	if m.Spec.ReversibilityGuard != nil {
		cond := strings.TrimSpace(m.Spec.ReversibilityGuard.Condition)
		if !strings.Contains(cond, "==") && !strings.Contains(cond, "!=") {
			errs = append(errs, ValidationError{
				File:    file,
				Code:    CodeReversibilityGuard,
				Field:   "spec.reversibilityGuard.condition",
				Message: "reversibilityGuard condition must be a simple == or != comparison",
			})
		}
		if m.Spec.ReversibilityGuard.OnViolation != "escalate_gate" && m.Spec.ReversibilityGuard.OnViolation != "route_dlq" {
			errs = append(errs, ValidationError{
				File:    file,
				Code:    CodeReversibilityGuard,
				Field:   "spec.reversibilityGuard.onViolation",
				Message: "onViolation must be escalate_gate or route_dlq",
			})
		}
	}

	// Lint 4 (extended): TEMPLATE_SANDBOX_VIOLATION on spec.shadow templates.
	if m.Spec.Shadow != nil {
		if m.Spec.Shadow.ResourceKey != "" {
			if err := checkTemplateSandbox("spec.shadow.resourceKey", m.Spec.Shadow.ResourceKey); err != nil {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeTemplateSandbox,
					Field:   "spec.shadow.resourceKey",
					Message: err.Error(),
				})
			}
		}
		if fv, ok := m.Spec.Shadow.ForwardValue.(string); ok && fv != "" {
			if err := checkTemplateSandbox("spec.shadow.forwardValue", fv); err != nil {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeTemplateSandbox,
					Field:   "spec.shadow.forwardValue",
					Message: err.Error(),
				})
			}
		}
	}

	// Lint 10: UNDO_PREFLIGHT_INVALID & UNDOABLE_UNTIL_INVALID
	if up := m.Spec.UndoPreflight; up != nil {
		drv := up.Driver
		if drv == "" {
			drv = string(m.Spec.Driver)
		}
		switch Driver(drv) {
		case DriverHTTP:
			if strings.TrimSpace(up.Method) == "" || strings.TrimSpace(up.URL) == "" {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeUndoPreflightInvalid,
					Field:   "spec.undo_preflight",
					Message: "http undo_preflight must specify method and url",
				})
			}
			if up.URL != "" && !strings.HasPrefix(up.URL, "https://") && !strings.HasPrefix(up.URL, "http://") {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeHTTPURLScheme,
					Field:   "spec.undo_preflight.url",
					Message: fmt.Sprintf("undo_preflight.url must start with https:// or http://, got %q", up.URL),
				})
			}
		case DriverMCP:
			toolName := strings.TrimSpace(up.ToolName)
			if toolName == "" {
				toolName = strings.TrimSpace(up.Tool)
			}
			if toolName == "" {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeUndoPreflightInvalid,
					Field:   "spec.undo_preflight.tool",
					Message: "mcp undo_preflight must specify tool or toolName",
				})
			}
			if up.ServerURL != "" && !strings.HasPrefix(up.ServerURL, "https://") && !strings.HasPrefix(up.ServerURL, "http://") {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeHTTPURLScheme,
					Field:   "spec.undo_preflight.serverUrl",
					Message: fmt.Sprintf("undo_preflight.serverUrl must start with https:// or http://, got %q", up.ServerURL),
				})
			}
		default:
			errs = append(errs, ValidationError{
				File:    file,
				Code:    CodeUndoPreflightInvalid,
				Field:   "spec.undo_preflight.driver",
				Message: fmt.Sprintf("unsupported undo_preflight driver %q (expected http or mcp)", drv),
			})
		}
		if up.Timeout != "" {
			if d, err := time.ParseDuration(up.Timeout); err != nil || d <= 0 {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeUndoPreflightInvalid,
					Field:   "spec.undo_preflight.timeout",
					Message: fmt.Sprintf("invalid positive duration %q", up.Timeout),
				})
			}
		}
		for _, pair := range []struct {
			field, tmpl string
		}{
			{"spec.undo_preflight.url", up.URL},
			{"spec.undo_preflight.bodyTemplate", up.BodyTemplate},
			{"spec.undo_preflight.serverUrl", up.ServerURL},
			{"spec.undo_preflight.argumentsTemplate", up.ArgumentsTemplate},
		} {
			if pair.tmpl != "" {
				if err := checkTemplateSandbox(pair.field, pair.tmpl); err != nil {
					errs = append(errs, ValidationError{
						File:    file,
						Code:    CodeTemplateSandbox,
						Field:   pair.field,
						Message: err.Error(),
					})
				}
			}
		}
		for hName, hVal := range up.Headers {
			field := "spec.undo_preflight.headers." + hName
			if err := checkTemplateSandbox(field, hVal); err != nil {
				errs = append(errs, ValidationError{File: file, Code: CodeTemplateSandbox, Field: field, Message: err.Error()})
			}
			if strings.Contains(hVal, ".secret.") && !redactedHeaders[strings.ToLower(hName)] {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeSecretRedaction,
					Field:   field,
					Message: fmt.Sprintf("header %q references .secret. and must be listed in spec.audit.redactFields", hName),
				})
			}
		}
		for idx, a := range up.Assertions {
			if !HasPredicateConstraint(a) {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeUndoPreflightInvalid,
					Field:   fmt.Sprintf("spec.undo_preflight.assertions[%d]", idx),
					Message: "assertion predicate must define at least one condition",
				})
			}
		}
	}

	if uu := m.Spec.UndoableUntil; uu != nil {
		if strings.TrimSpace(uu.MaxUndoWindow) != "" {
			if d, err := time.ParseDuration(uu.MaxUndoWindow); err != nil || d <= 0 {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeUndoableUntilInvalid,
					Field:   "spec.undoable_until.max_undo_window",
					Message: fmt.Sprintf("max_undo_window %q must be a positive duration (e.g., 30m, 24h)", uu.MaxUndoWindow),
				})
			}
		}
		for idx, g := range uu.StateGuards {
			if !HasPredicateConstraint(g) {
				errs = append(errs, ValidationError{
					File:    file,
					Code:    CodeUndoableUntilInvalid,
					Field:   fmt.Sprintf("spec.undoable_until.state_guards[%d]", idx),
					Message: fmt.Sprintf("state_guard %q must declare equals, not_equals, allowed_values, forbidden_values, or numeric bounds", g.Path),
				})
			}
			for _, b := range []struct {
				name string
				val  any
			}{{"gt", g.GT}, {"gte", g.GTE}, {"lt", g.LT}, {"lte", g.LTE}} {
				if b.val != nil {
					if _, ok := ToExactRat(b.val); !ok {
						errs = append(errs, ValidationError{
							File:    file,
							Code:    CodeUndoableUntilInvalid,
							Field:   fmt.Sprintf("spec.undoable_until.state_guards[%d].%s", idx, b.name),
							Message: fmt.Sprintf("invalid numeric bound %v", b.val),
						})
					}
				}
			}
		}
	}

	return errs
}

func collectRedactedHeaders(audit *AuditConfig) map[string]bool {
	out := make(map[string]bool)
	if audit == nil {
		return out
	}
	const prefix = "$.headers."
	for _, field := range audit.RedactFields {
		if strings.HasPrefix(strings.ToLower(field), prefix) {
			name := strings.ToLower(strings.TrimSpace(field[len(prefix):]))
			if name != "" {
				out[name] = true
			}
		}
	}
	return out
}

func checkTemplateSandbox(name, text string) error {
	if !strings.Contains(text, "{{") && !strings.Contains(text, "}}") {
		return nil
	}
	trees, err := parse.Parse(name, text, "", "", allowedTemplateFuncs)
	if err != nil {
		return err
	}
	for _, tree := range trees {
		if tree == nil || tree.Root == nil {
			continue
		}
		if err := walkTemplateNode(tree.Root); err != nil {
			return err
		}
	}
	return nil
}

func walkTemplateNode(node parse.Node) error {
	if node == nil {
		return nil
	}
	switch n := node.(type) {
	case *parse.ListNode:
		if n == nil {
			return nil
		}
		for _, child := range n.Nodes {
			if err := walkTemplateNode(child); err != nil {
				return err
			}
		}
	case *parse.ActionNode:
		return walkTemplateNode(n.Pipe)
	case *parse.PipeNode:
		if n == nil {
			return nil
		}
		for _, cmd := range n.Cmds {
			if err := walkTemplateNode(cmd); err != nil {
				return err
			}
		}
	case *parse.CommandNode:
		for _, arg := range n.Args {
			if ident, ok := arg.(*parse.IdentifierNode); ok {
				if forbiddenTemplateBuiltins[ident.Ident] {
					return fmt.Errorf("template function %q is forbidden by sandbox policy", ident.Ident)
				}
				if _, ok := allowedTemplateFuncs[ident.Ident]; !ok {
					return fmt.Errorf("template function %q is not in allowlist [urlquery, json, printf]", ident.Ident)
				}
			}
			if err := walkTemplateNode(arg); err != nil {
				return err
			}
		}
	case *parse.IfNode:
		if err := walkTemplateNode(n.Pipe); err != nil {
			return err
		}
		if err := walkTemplateNode(n.List); err != nil {
			return err
		}
		return walkTemplateNode(n.ElseList)
	case *parse.RangeNode:
		if err := walkTemplateNode(n.Pipe); err != nil {
			return err
		}
		if err := walkTemplateNode(n.List); err != nil {
			return err
		}
		return walkTemplateNode(n.ElseList)
	case *parse.WithNode:
		if err := walkTemplateNode(n.Pipe); err != nil {
			return err
		}
		if err := walkTemplateNode(n.List); err != nil {
			return err
		}
		return walkTemplateNode(n.ElseList)
	case *parse.ChainNode:
		if n == nil {
			return nil
		}
		return walkTemplateNode(n.Node)
	case *parse.TemplateNode:
		return walkTemplateNode(n.Pipe)
	}
	return nil
}

// DriftWarning flags valid HTTP manifests that cannot use an atomic conditional write.
func DriftWarning(m *Manifest) string {
	if m == nil || m.Spec.Driver != DriverHTTP {
		return ""
	}
	d := m.Spec.DriftCheck
	if d == nil || d.Mode != "strict_cas" {
		return ""
	}
	if strings.TrimSpace(d.ETagPath) == "" || strings.TrimSpace(d.IfMatchHeader) == "" {
		return "HTTP strict_cas needs both etagPath and ifMatchHeader for atomic protection; a concurrent update can occur between the fallback read and write"
	}
	return ""
}
