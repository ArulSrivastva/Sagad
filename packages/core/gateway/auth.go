package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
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

func deriveAgentIDFromToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return "agent_" + hex.EncodeToString(sum[:8])
}

// AuthConfig enforces strict principal separation between Agent (:8080) and Operator (:9090).
type AuthConfig struct {
	AgentToken        string
	OperatorToken     string
	DevInsecureNoAuth bool
}

// Validate fails closed if tokens are missing or identical (unless DevInsecureNoAuth is true).
func (c AuthConfig) Validate() error {
	if c.DevInsecureNoAuth {
		return nil
	}
	if c.AgentToken == "" || c.OperatorToken == "" {
		return errors.New("gateway: agent and operator tokens are required (or pass --dev-insecure-no-auth)")
	}
	if subtle.ConstantTimeCompare([]byte(c.AgentToken), []byte(c.OperatorToken)) == 1 {
		return errors.New("gateway: agent and operator tokens must be distinct")
	}
	return nil
}

// AgentAuthMiddleware enforces Bearer token authentication on the Agent HTTP listener.
func (c AuthConfig) AgentAuthMiddleware(next http.Handler) http.Handler {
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
		if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(c.AgentToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithAgentID(r.Context(), deriveAgentIDFromToken(tok))))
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
