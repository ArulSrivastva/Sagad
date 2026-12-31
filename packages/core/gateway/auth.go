package gateway

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type agentIDContextKey struct{}
type operatorIDContextKey struct{}

// ErrOperatorIdentityMismatch is returned when an Admin gRPC caller supplies an
// operator_id that differs from the server-verified token identity.
var ErrOperatorIdentityMismatch = errors.New("gateway: operator_id does not match authenticated token")

// AgentIDFromContext returns the authenticated agent principal ID attached by AgentAuthMiddleware.
func AgentIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(agentIDContextKey{}).(string); ok {
		return v
	}
	return ""
}

// WithAgentID attaches an explicit agent ID to ctx (useful in tests and internal callers).
func WithAgentID(ctx context.Context, agentID string) context.Context {
	return context.WithValue(ctx, agentIDContextKey{}, agentID)
}

// OperatorIDFromContext returns the authenticated operator principal ID attached by AdminUnaryInterceptor.
func OperatorIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(operatorIDContextKey{}).(string); ok {
		return v
	}
	return ""
}

// WithOperatorID attaches an explicit operator ID to ctx (useful in tests and internal callers).
func WithOperatorID(ctx context.Context, operatorID string) context.Context {
	return context.WithValue(ctx, operatorIDContextKey{}, operatorID)
}

// ParseOperatorTokens parses comma-separated "operator_id=token" pairs.
func ParseOperatorTokens(raw string) (map[string]string, error) {
	return parseIDTokenPairs(raw, "operator")
}

// GenerateWorkerID returns a unique per-instance worker identifier in the form
// "<hostname>-<pid>-<8hex>" using crypto/rand.
func GenerateWorkerID() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "sagad"
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%s-%d-%s", host, os.Getpid(), hex.EncodeToString(rnd[:]))
}

// ParseAgentTokens parses comma-separated "agent_id=token" pairs.
func ParseAgentTokens(raw string) (map[string]string, error) {
	return parseIDTokenPairs(raw, "agent")
}

func parseIDTokenPairs(raw, role string) (map[string]string, error) {
	out := make(map[string]string)
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}
	for _, entry := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		parts := strings.SplitN(trimmed, "=", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("gateway: invalid %s token entry %q (expected %s_id=token)", role, trimmed, role)
		}
		id := strings.TrimSpace(parts[0])
		tok := strings.TrimSpace(parts[1])
		if id == "" || tok == "" {
			return nil, fmt.Errorf("gateway: invalid %s token entry %q (empty id or token)", role, trimmed)
		}
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("gateway: duplicate %s id %q", role, id)
		}
		out[id] = tok
	}
	return out, nil
}

// AuthConfig enforces strict principal separation between Agent (:8080) and Operator (:9090).
// Supports legacy single AgentToken ("default") / OperatorToken ("default-operator")
// as well as named AgentTokens and OperatorTokens maps.
type AuthConfig struct {
	AgentToken        string
	AgentTokens       map[string]string
	OperatorToken     string
	OperatorTokens    map[string]string
	DevInsecureNoAuth bool
}

func (c AuthConfig) resolvedAgentTokens() map[string]string {
	out := make(map[string]string, len(c.AgentTokens)+1)
	for id, tok := range c.AgentTokens {
		if id != "" && tok != "" {
			out[id] = tok
		}
	}
	if c.AgentToken != "" {
		if _, exists := out["default"]; !exists {
			out["default"] = c.AgentToken
		}
	}
	return out
}

func (c AuthConfig) resolvedOperatorTokens() map[string]string {
	out := make(map[string]string, len(c.OperatorTokens)+1)
	for id, tok := range c.OperatorTokens {
		if id != "" && tok != "" {
			out[id] = tok
		}
	}
	if c.OperatorToken != "" {
		if _, exists := out["default-operator"]; !exists {
			out["default-operator"] = c.OperatorToken
		}
	}
	return out
}

// Validate fails closed if tokens are missing, duplicated within a role, or shared across roles
// (unless DevInsecureNoAuth is true).
func (c AuthConfig) Validate() error {
	if c.DevInsecureNoAuth {
		return nil
	}
	agents := c.resolvedAgentTokens()
	operators := c.resolvedOperatorTokens()
	if len(agents) == 0 || len(operators) == 0 {
		return errors.New("gateway: agent and operator tokens are required (or pass --dev-insecure-no-auth)")
	}
	seenAgents := make([]string, 0, len(agents))
	for id, tok := range agents {
		for opID, opTok := range operators {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(opTok)) == 1 {
				return fmt.Errorf("gateway: agent token for %q must differ from operator token for %q", id, opID)
			}
		}
		for _, prev := range seenAgents {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(prev)) == 1 {
				return fmt.Errorf("gateway: duplicate agent token detected for %q", id)
			}
		}
		seenAgents = append(seenAgents, tok)
	}
	seenOps := make([]string, 0, len(operators))
	for id, tok := range operators {
		for _, prev := range seenOps {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(prev)) == 1 {
				return fmt.Errorf("gateway: duplicate operator token detected for %q", id)
			}
		}
		seenOps = append(seenOps, tok)
	}
	return nil
}

// AgentAuthMiddleware enforces Bearer token authentication on the Agent HTTP listener.
func (c AuthConfig) AgentAuthMiddleware(next http.Handler) http.Handler {
	agents := c.resolvedAgentTokens()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if c.DevInsecureNoAuth {
			next.ServeHTTP(w, r.WithContext(WithAgentID(r.Context(), "dev-local")))
			return
		}
		tok := extractBearerToken(r.Header.Get("Authorization"))
		if tok == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Compare against all configured agent tokens without early exit.
		matchedID := ""
		for id, expected := range agents {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
				matchedID = id
			}
		}
		if matchedID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithAgentID(r.Context(), matchedID)))
	})
}

// AdminUnaryInterceptor enforces Operator-only Bearer token authentication on Admin gRPC
// and attaches the server-verified operator_id to the request context.
func (c AuthConfig) AdminUnaryInterceptor() grpc.UnaryServerInterceptor {
	operators := c.resolvedOperatorTokens()
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if c.DevInsecureNoAuth {
			return handler(WithOperatorID(ctx, "dev-operator"), req)
		}
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "missing authorization metadata")
		}
		vals := md.Get("authorization")
		if len(vals) == 0 {
			return nil, status.Error(codes.Unauthenticated, "missing authorization token")
		}
		tok := extractBearerToken(vals[0])
		if tok == "" {
			return nil, status.Error(codes.Unauthenticated, "invalid authorization scheme")
		}
		// Compare against all configured operator tokens without early exit.
		matchedID := ""
		for id, expected := range operators {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
				matchedID = id
			}
		}
		if matchedID == "" {
			return nil, status.Error(codes.PermissionDenied, "operator role required")
		}
		return handler(WithOperatorID(ctx, matchedID), req)
	}
}

// OperatorAuthMiddleware enforces Operator-only Bearer token authentication on
// the opt-in Admin HTTP listener and attaches the server-verified operator_id
// to the request context. Agent tokens are never accepted.
func (c AuthConfig) OperatorAuthMiddleware(next http.Handler) http.Handler {
	operators := c.resolvedOperatorTokens()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.DevInsecureNoAuth {
			next.ServeHTTP(w, r.WithContext(WithOperatorID(r.Context(), "dev-operator")))
			return
		}
		tok := extractBearerToken(r.Header.Get("Authorization"))
		if tok == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Compare against all configured operator tokens without early exit.
		matchedID := ""
		for id, expected := range operators {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
				matchedID = id
			}
		}
		if matchedID == "" {
			http.Error(w, "forbidden: operator role required", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithOperatorID(r.Context(), matchedID)))
	})
}

func extractBearerToken(header string) string {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}
