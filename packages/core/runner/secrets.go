// Package runner implements the sandboxed comp-runner executor, secret resolution,
// retry engine, SSRF-hardened HTTP driver, and parameterized PostgreSQL CAS driver.
package runner

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
)

var nonAlnumRe = regexp.MustCompile(`[^A-Za-z0-9]+`)

// SecretProvider resolves secret://<namespace>/<key> references exclusively
// inside comp-runner before outbound driver calls.
type SecretProvider interface {
	Resolve(ctx context.Context, ref string) (string, error)
}

// EnvSecretProvider maps secret://namespace/key references to
// SAGAD_SECRET_NAMESPACE_KEY environment variables and fails closed if unset/empty.
type EnvSecretProvider struct{}

// Resolve looks up the mapped environment variable for ref.
func (EnvSecretProvider) Resolve(_ context.Context, ref string) (string, error) {
	envName, err := SecretRefToEnvVar(ref)
	if err != nil {
		return "", err
	}
	val := os.Getenv(envName)
	if val == "" {
		return "", fmt.Errorf("%w: %s (env %s)", ErrSecretNotFound, ref, envName)
	}
	return val, nil
}

// SecretRefToEnvVar converts secret://stripe/api_key to SAGAD_SECRET_STRIPE_API_KEY.
func SecretRefToEnvVar(ref string) (string, error) {
	const prefix = "secret://"
	if !strings.HasPrefix(ref, prefix) {
		return "", fmt.Errorf("%w: invalid secret ref %q (expected secret://namespace/key)", ErrSecretNotFound, ref)
	}
	rest := strings.TrimPrefix(ref, prefix)
	normalized := strings.Trim(nonAlnumRe.ReplaceAllString(rest, "_"), "_")
	if normalized == "" {
		return "", fmt.Errorf("%w: empty secret ref %q", ErrSecretNotFound, ref)
	}
	return "SAGAD_SECRET_" + strings.ToUpper(normalized), nil
}

// MapSecretProvider is an in-memory SecretProvider for deterministic unit tests.
type MapSecretProvider struct {
	Values map[string]string
}

// Resolve returns the configured value for ref or ErrSecretNotFound.
func (m MapSecretProvider) Resolve(_ context.Context, ref string) (string, error) {
	if m.Values == nil {
		return "", fmt.Errorf("%w: %s", ErrSecretNotFound, ref)
	}
	v, ok := m.Values[ref]
	if !ok || v == "" {
		return "", fmt.Errorf("%w: %s", ErrSecretNotFound, ref)
	}
	return v, nil
}
