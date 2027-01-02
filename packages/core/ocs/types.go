// Package ocs loads and validates Open Compensator Spec (OCS v0.1) manifests.
package ocs

import "fmt"

const (
	// APIVersion is the canonical apiVersion for OCS v0.1 manifests.
	APIVersion = "ocs.sagad.io/v1alpha1"
	// Kind is the canonical kind for OCS v0.1 manifests.
	Kind = "Compensator"
)

// Reversibility classifies how an external tool mutation can be undone.
type Reversibility string

const (
	ReversibilityReadOnly      Reversibility = "read_only"
	ReversibilityReversible    Reversibility = "reversible"
	ReversibilityDelayedRecall Reversibility = "delayed_recall"
	ReversibilityIrreversible  Reversibility = "irreversible"
)

// Driver identifies the compensator execution backend.
type Driver string

const (
	DriverHTTP     Driver = "http"
	DriverPostgres Driver = "postgres"
	DriverMCP      Driver = "mcp"
	DriverPlugin   Driver = "plugin"
)

// Verification annotation keys used by sagactl draft, verify --stamp, and strict loading.
const (
	AnnotationVerificationStatus = "sagad.io/verification-status"
	AnnotationVerifiedAt         = "sagad.io/verified-at"
	AnnotationManifestSHA256     = "sagad.io/manifest-sha256"
)

// Manifest represents a complete OCS v0.1 Compensator document.
type Manifest struct {
	APIVersion string   `json:"apiVersion" yaml:"apiVersion"`
	Kind       string   `json:"kind" yaml:"kind"`
	Metadata   Metadata `json:"metadata" yaml:"metadata"`
	Spec       Spec     `json:"spec" yaml:"spec"`
}

// Metadata identifies a compensator manifest.
type Metadata struct {
	Name        string            `json:"name" yaml:"name"`
	Version     string            `json:"version" yaml:"version"`
	Description string            `json:"description,omitempty" yaml:"description,omitempty"`
	Owner       string            `json:"owner,omitempty" yaml:"owner,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty" yaml:"annotations,omitempty"`
}

// Spec describes the reversibility, driver, schema, and lifecycle operations.
type Spec struct {
	Reversibility Reversibility  `json:"reversibility" yaml:"reversibility"`
	Driver        Driver         `json:"driver" yaml:"driver"`
	CredentialRef string         `json:"credentialRef,omitempty" yaml:"credentialRef,omitempty"`
	RecallWindow  string         `json:"recallWindow,omitempty" yaml:"recallWindow,omitempty"`
	GatePolicy    *GatePolicy    `json:"gatePolicy,omitempty" yaml:"gatePolicy,omitempty"`
	RetryPolicy   *RetryPolicy   `json:"retryPolicy,omitempty" yaml:"retryPolicy,omitempty"`
	InputSchema   map[string]any `json:"inputSchema" yaml:"inputSchema"`
	Preflight     *Operation     `json:"preflight,omitempty" yaml:"preflight,omitempty"`
	Forward       *Operation     `json:"forward" yaml:"forward"`
	Compensate              *Operation            `json:"compensate,omitempty" yaml:"compensate,omitempty"`
	DriftCheck              *DriftCheck           `json:"driftCheck,omitempty" yaml:"driftCheck,omitempty"`
	ReversibilityGuard      *ReversibilityGuard   `json:"reversibilityGuard,omitempty" yaml:"reversibilityGuard,omitempty"`
	CompensationAssert      string                `json:"compensation_assert,omitempty" yaml:"compensation_assert,omitempty"`
	UndoPreflight           *UndoPreflightConfig  `json:"undo_preflight,omitempty" yaml:"undo_preflight,omitempty"`
	UndoableUntil           *UndoableUntilConfig  `json:"undoable_until,omitempty" yaml:"undoable_until,omitempty"`
	Leftovers               []LeftoverDeclaration `json:"leftovers,omitempty" yaml:"leftovers,omitempty"`
	IrreversibleSideEffects []LeftoverDeclaration `json:"irreversible_side_effects,omitempty" yaml:"irreversible_side_effects,omitempty"`
	Audit                   *AuditConfig          `json:"audit,omitempty" yaml:"audit,omitempty"`
	Shadow                  *ShadowConfig         `json:"shadow,omitempty" yaml:"shadow,omitempty"`
}

// UndoPreflightConfig declares a pre-act viability probe executed before forward writes.
type UndoPreflightConfig struct {
	Driver            string                `json:"driver,omitempty" yaml:"driver,omitempty"`
	Method            string                `json:"method,omitempty" yaml:"method,omitempty"`
	URL               string                `json:"url,omitempty" yaml:"url,omitempty"`
	Headers           map[string]string     `json:"headers,omitempty" yaml:"headers,omitempty"`
	BodyTemplate      string                `json:"bodyTemplate,omitempty" yaml:"bodyTemplate,omitempty"`
	ExpectedStatus    []int                 `json:"expected_status,omitempty" yaml:"expected_status,omitempty"`
	ServerURL         string                `json:"serverUrl,omitempty" yaml:"serverUrl,omitempty"`
	Tool              string                `json:"tool,omitempty" yaml:"tool,omitempty"`
	ToolName          string                `json:"toolName,omitempty" yaml:"toolName,omitempty"`
	Arguments         map[string]any        `json:"arguments,omitempty" yaml:"arguments,omitempty"`
	ArgumentsTemplate string                `json:"argumentsTemplate,omitempty" yaml:"argumentsTemplate,omitempty"`
	Assertions        []StateGuardPredicate `json:"assertions,omitempty" yaml:"assertions,omitempty"`
	Timeout           string                `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	TimeoutMs         int                   `json:"timeoutMs,omitempty" yaml:"timeoutMs,omitempty"`
}

// UndoableUntilConfig defines time and state point-of-no-return boundaries for undo.
type UndoableUntilConfig struct {
	MaxUndoWindow   string                `json:"max_undo_window,omitempty" yaml:"max_undo_window,omitempty"`
	StateGuards     []StateGuardPredicate `json:"state_guards,omitempty" yaml:"state_guards,omitempty"`
	RemediationHint string                `json:"remediation_hint,omitempty" yaml:"remediation_hint,omitempty"`
	DraftTemplate   string                `json:"draft_template,omitempty" yaml:"draft_template,omitempty"`
}

// StateGuardPredicate defines a strict, declarative JSON-path predicate without code eval.
type StateGuardPredicate struct {
	Path            string `json:"path" yaml:"path"`
	Equals          any    `json:"equals,omitempty" yaml:"equals,omitempty"`
	NotEquals       any    `json:"not_equals,omitempty" yaml:"not_equals,omitempty"`
	AllowedValues   []any  `json:"allowed_values,omitempty" yaml:"allowed_values,omitempty"`
	ForbiddenValues []any  `json:"forbidden_values,omitempty" yaml:"forbidden_values,omitempty"`
	GT              any    `json:"gt,omitempty" yaml:"gt,omitempty"`
	GTE             any    `json:"gte,omitempty" yaml:"gte,omitempty"`
	LT              any    `json:"lt,omitempty" yaml:"lt,omitempty"`
	LTE             any    `json:"lte,omitempty" yaml:"lte,omitempty"`
}

// LeftoverDeclaration describes an external side effect that remains after
// rollback or cannot be undone automatically.
type LeftoverDeclaration struct {
	Kind                 string `json:"kind" yaml:"kind"`
	Description          string `json:"description" yaml:"description"`
	SuggestedRemediation string `json:"suggested_remediation,omitempty" yaml:"suggested_remediation,omitempty"`
	DraftTemplate        string `json:"draft_template,omitempty" yaml:"draft_template,omitempty"`
}

// ShadowConfig defines deterministic in-memory state overlay simulation metadata.
type ShadowConfig struct {
	ResourceKey     string         `json:"resourceKey" yaml:"resourceKey"`
	Field           string         `json:"field" yaml:"field"`
	InitialValue    any            `json:"initialValue,omitempty" yaml:"initialValue,omitempty"`
	ForwardValue    any            `json:"forwardValue,omitempty" yaml:"forwardValue,omitempty"`
	SimulatedOutput map[string]any `json:"simulatedOutput,omitempty" yaml:"simulatedOutput,omitempty"`
}

// GatePolicy configures human commit-gate requirements.
type GatePolicy struct {
	RequireApproval bool   `json:"requireApproval" yaml:"requireApproval"`
	Timeout         string `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	OnTimeout       string `json:"onTimeout,omitempty" yaml:"onTimeout,omitempty"`
}

// RetryPolicy configures exponential backoff retry behavior.
type RetryPolicy struct {
	MaxAttempts          int   `json:"maxAttempts" yaml:"maxAttempts"`
	BaseBackoffMs        int   `json:"baseBackoffMs,omitempty" yaml:"baseBackoffMs,omitempty"`
	MaxBackoffMs         int   `json:"maxBackoffMs,omitempty" yaml:"maxBackoffMs,omitempty"`
	RetryableStatusCodes []int `json:"retryableStatusCodes,omitempty" yaml:"retryableStatusCodes,omitempty"`
}

// Operation defines a single preflight, forward, or compensate action.
type Operation struct {
	TimeoutMs    int               `json:"timeoutMs" yaml:"timeoutMs"`
	Method       string            `json:"method,omitempty" yaml:"method,omitempty"`
	URL          string            `json:"url,omitempty" yaml:"url,omitempty"`
	Headers      map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	BodyTemplate string            `json:"bodyTemplate,omitempty" yaml:"bodyTemplate,omitempty"`
	SQL               string            `json:"sql,omitempty" yaml:"sql,omitempty"`
	Params            []string          `json:"params,omitempty" yaml:"params,omitempty"`
	ServerURL                 string            `json:"serverUrl,omitempty" yaml:"serverUrl,omitempty"`
	// Command/Args select the stdio MCP transport instead of ServerURL:
	// the driver spawns Command with Args and speaks JSON-RPC over
	// stdin/stdout. Env entries are templated and are the only way a
	// secret reaches the child (host env is not inherited by default).
	Command                   string            `json:"command,omitempty" yaml:"command,omitempty"`
	Args                      []string          `json:"args,omitempty" yaml:"args,omitempty"`
	Env                       map[string]string `json:"env,omitempty" yaml:"env,omitempty"`
	ToolName                  string            `json:"toolName,omitempty" yaml:"toolName,omitempty"`
	ArgumentsTemplate         string            `json:"argumentsTemplate,omitempty" yaml:"argumentsTemplate,omitempty"`
	DefiniteRejectionStatuses []int             `json:"definiteRejectionStatuses,omitempty" yaml:"definiteRejectionStatuses,omitempty"`
	Extract                   map[string]string `json:"extract,omitempty" yaml:"extract,omitempty"`
	// ExtractTypes optionally names the JSON type each extract key must have.
	// `sagactl verify` reports a mismatch as schema drift.
	ExtractTypes map[string]string `json:"extractTypes,omitempty" yaml:"extractTypes,omitempty"`
}

// DriftCheck configures post-forward drift detection during rollback.
type DriftCheck struct {
	Mode          string `json:"mode" yaml:"mode"`
	Expression    string `json:"expression,omitempty" yaml:"expression,omitempty"`
	ETagPath      string `json:"etagPath,omitempty" yaml:"etagPath,omitempty"`
	IfMatchHeader string `json:"ifMatchHeader,omitempty" yaml:"ifMatchHeader,omitempty"`
}

// ReversibilityGuard declares a conditional reversibility predicate evaluated
// before compensation (e.g., verifying a credit has not been consumed by a finalized invoice).
type ReversibilityGuard struct {
	Condition   string `json:"condition" yaml:"condition"`
	OnViolation string `json:"onViolation" yaml:"onViolation"` // "escalate_gate" or "route_dlq"
	Reason      string `json:"reason,omitempty" yaml:"reason,omitempty"`
}

// AuditConfig configures secret redaction and retention metadata.
type AuditConfig struct {
	RedactFields   []string `json:"redactFields,omitempty" yaml:"redactFields,omitempty"`
	RetentionClass string   `json:"retentionClass,omitempty" yaml:"retentionClass,omitempty"`
}

// ValidationError describes a single schema, decoding, or static security finding.
type ValidationError struct {
	File    string `json:"file"`
	Code    string `json:"code"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// Error implements the error interface.
func (e ValidationError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("%s [%s] %s: %s", e.File, e.Code, e.Field, e.Message)
	}
	return fmt.Sprintf("%s [%s]: %s", e.File, e.Code, e.Message)
}

// Canonical rule codes emitted by the validator.
const (
	CodeYAMLParse              = "YAML_PARSE"
	CodeUnknownField           = "UNKNOWN_FIELD"
	CodeSchemaValidation       = "SCHEMA_VALIDATION"
	CodeInvalidInputSchema     = "INVALID_INPUT_SCHEMA"
	CodeSQLTemplateInterpolate = "SQL_TEMPLATE_INTERPOLATION"
	CodeDriverOpMismatch       = "DRIVER_OPERATION_MISMATCH"
	CodeHTTPURLScheme          = "HTTP_URL_SCHEME"
	CodeTemplateSandbox        = "TEMPLATE_SANDBOX_VIOLATION"
	CodeSecretRedaction        = "SECRET_REDACTION_REQUIRED"
	CodeReadOnlyMutation       = "READ_ONLY_MUTATION_FIELDS"
	CodeRetryBackoffInversion  = "RETRY_BACKOFF_INVERSION"
	CodeDriftCheckIncomplete    = "DRIFT_CHECK_INCOMPLETE"
	CodeReversibilityGuard      = "REVERSIBILITY_GUARD_INVALID"
	CodeUndoPreflightInvalid    = "UNDO_PREFLIGHT_INVALID"
	CodeUndoableUntilInvalid    = "UNDOABLE_UNTIL_INVALID"
	CodeExtractTypesInvalid     = "EXTRACT_TYPES_INVALID"
)
