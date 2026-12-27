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
			return nil, fmt.Errorf("gateway: invalid agent token entry %q (expected agent_id=token)", trimmed)
		}
		agentID := strings.TrimSpace(parts[0])
		tok := strings.TrimSpace(parts[1])
		if agentID == "" || tok == "" {
			return nil, fmt.Errorf("gateway: invalid agent token entry %q (empty id or token)", trimmed)
		}
		if _, dup := out[agentID]; dup {
			return nil, fmt.Errorf("gateway: duplicate agent id %q", agentID)
		}
		out[agentID] = tok
	}
	return out, nil
}

// AuthConfig enforces strict principal separation between Agent (:8080) and Operator (:9090).
// Supports either legacy single AgentToken (mapped to "default") or named AgentTokens.
type AuthConfig struct {
	AgentToken        string
	AgentTokens       map[string]string
	OperatorToken     string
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

// Validate fails closed if tokens are missing, duplicated, or identical to OperatorToken
// (unless DevInsecureNoAuth is true).
func (c AuthConfig) Validate() error {
	if c.DevInsecureNoAuth {
		return nil
	}
	agents := c.resolvedAgentTokens()
	if len(agents) == 0 || c.OperatorToken == "" {
		return errors.New("gateway: agent and operator tokens are required (or pass --dev-insecure-no-auth)")
	}
	seen := make([]string, 0, len(agents))
	for id, tok := range agents {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(c.OperatorToken)) == 1 {
			return fmt.Errorf("gateway: agent token for %q must differ from operator token", id)
		}
		for _, prev := range seen {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(prev)) == 1 {
				return fmt.Errorf("gateway: duplicate agent token detected for %q", id)
			}
		}
		seen = append(seen, tok)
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

// AdminUnaryInterceptor enforces Operator-only Bearer token authentication on Admin gRPC.
func (c AuthConfig) AdminUnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if c.DevInsecureNoAuth {
			return handler(ctx, req)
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
		if subtle.ConstantTimeCompare([]byte(tok), []byte(c.OperatorToken)) != 1 {
			return nil, status.Error(codes.PermissionDenied, "operator role required")
		}
		return handler(ctx, req)
	}
}

func extractBearerToken(header string) string {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}
