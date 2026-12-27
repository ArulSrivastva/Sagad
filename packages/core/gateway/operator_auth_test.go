package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestParseAndValidateOperatorTokens(t *testing.T) {
	ops, err := ParseOperatorTokens("alice=tok_alice,bob=tok_bob")
	if err != nil {
		t.Fatalf("ParseOperatorTokens: %v", err)
	}
	if ops["alice"] != "tok_alice" || ops["bob"] != "tok_bob" {
		t.Fatalf("unexpected parsed operator tokens: %+v", ops)
	}

	// Duplicate operator token fails closed.
	dupCfg := AuthConfig{
		AgentToken:     "tok_agent",
		OperatorTokens: map[string]string{"alice": "same", "bob": "same"},
	}
	if err := dupCfg.Validate(); err == nil {
		t.Fatal("expected duplicate operator tokens to fail closed")
	}

	// Cross-role match fails closed.
	crossCfg := AuthConfig{
		AgentTokens:    map[string]string{"bot1": "shared"},
		OperatorTokens: map[string]string{"alice": "shared"},
	}
	if err := crossCfg.Validate(); err == nil {
		t.Fatal("expected agent/operator token collision to fail closed")
	}
}

func TestOperatorIdentityVerificationAndSpoofRejection(t *testing.T) {
	authCfg := AuthConfig{
		AgentToken:     "tok_agent",
		OperatorTokens: map[string]string{"alice": "tok_alice", "bob": "tok_bob"},
	}
	if err := authCfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	interceptor := authCfg.AdminUnaryInterceptor()

	// Alice authenticates and gets alice in context.
	aliceCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer tok_alice"))
	var gotAlice string
	if _, err := interceptor(aliceCtx, nil, nil, func(ctx context.Context, _ any) (any, error) {
		gotAlice = OperatorIDFromContext(ctx)
		id, rErr := resolveVerifiedOperatorID(ctx, "")
		if rErr != nil {
			return nil, rErr
		}
		if id != "alice" {
			t.Fatalf("expected resolved alice, got %q", id)
		}
		// Spoofing bob must fail with PermissionDenied.
		if _, spoofErr := resolveVerifiedOperatorID(ctx, "bob"); spoofErr == nil || status.Code(spoofErr) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied on spoofed bob, got %v", spoofErr)
		}
		return "ok", nil
	}); err != nil {
		t.Fatalf("alice call failed: %v", err)
	}
	if gotAlice != "alice" {
		t.Fatalf("expected alice in context, got %q", gotAlice)
	}

	// Bob authenticates as bob.
	bobCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer tok_bob"))
	if _, err := interceptor(bobCtx, nil, nil, func(ctx context.Context, _ any) (any, error) {
		if id := OperatorIDFromContext(ctx); id != "bob" {
			t.Fatalf("expected bob in context, got %q", id)
		}
		return "ok", nil
	}); err != nil {
		t.Fatalf("bob call failed: %v", err)
	}
}

func TestAdminGRPCTLS13Handshake(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load keypair: %v", err)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	authCfg := AuthConfig{AgentToken: "tok_agent", OperatorTokens: map[string]string{"alice": "tok_alice"}}
	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}})),
		grpc.UnaryInterceptor(authCfg.AdminUnaryInterceptor()),
	)
	RegisterAdminServer(srv, NewAdminServer(nil, nil, nil, nil))
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	cc, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
	})))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = cc.Close() }()

	// Verify TLS handshake succeeds and auth interceptor rejects missing token with Unauthenticated.
	client := NewAdminClient(cc)
	_, err = client.ListRuns(context.Background(), &ListRunsRequest{Limit: 1})
	if err == nil || !strings.Contains(err.Error(), "Unauthenticated") {
		t.Fatalf("expected Unauthenticated over TLS 1.3 gRPC, got %v", err)
	}
}
