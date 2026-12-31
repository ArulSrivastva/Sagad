package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/outbox"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
	"github.com/ArulSrivastva/Sagad/packages/core/sim"
	"github.com/ArulSrivastva/Sagad/packages/core/watch"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// Version is overridden at link time via -ldflags "-X main.Version=...".
var Version = "dev"

func versionString() string {
	v := Version
	if v == "" || v == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			v = bi.Main.Version
		} else {
			v = "dev"
		}
	}
	return fmt.Sprintf("sagad %s", v)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	showVersion := flag.Bool("version", false, "Print version and exit")
	dbDriver := flag.String("db-driver", envOr("SAGAD_DB_DRIVER", "sqlite"), "Ledger driver: sqlite or postgres")
	dbDSN := flag.String("db-dsn", envOr("SAGAD_DB_DSN", "sagad.db"), "SQLite file path or PostgreSQL DSN")
	manifestsDir := flag.String("manifests", envOr("SAGAD_MANIFESTS_DIR", "compensators"), "Directory containing OCS v0.1 manifests")
	policyPath := flag.String("policy", envOr("SAGAD_POLICY_FILE", ""), "Optional sagad.policy.yaml path")
	agentAddr := flag.String("agent-addr", envOr("SAGAD_AGENT_ADDR", "127.0.0.1:8080"), "Agent MCP HTTP listen address")
	adminAddr := flag.String("admin-addr", envOr("SAGAD_ADMIN_ADDR", "127.0.0.1:9090"), "Admin gRPC listen address (or unix:///path)")
	adminHTTPAddr := flag.String("admin-http-addr", envOr("SAGAD_ADMIN_HTTP_ADDR", ""), "Optional Admin HTTP Decision Card listen address (disabled when empty; never shared with Agent MCP listener)")
	signingKeyEnv := flag.String("signing-key-env", "SAGAD_AUDIT_KEY", "Env var containing >=32-byte HMAC audit signing key")
	agentTokenEnv := flag.String("agent-token-env", "SAGAD_AGENT_TOKEN", "Env var containing single legacy agent bearer token")
	agentTokensEnv := flag.String("agent-tokens", envOr("SAGAD_AGENT_TOKENS", ""), "Comma-separated agent_id=token pairs")
	agentTokensFile := flag.String("agent-tokens-file", envOr("SAGAD_AGENT_TOKENS_FILE", ""), "Optional file containing comma/newline-separated agent_id=token pairs")
	workerIDFlag := flag.String("worker-id", envOr("SAGAD_WORKER_ID", ""), "Optional unique worker ID (defaults to hostname-pid-rand)")
	operatorTokenEnv := flag.String("operator-token-env", "SAGAD_OPERATOR_TOKEN", "Env var containing single legacy operator bearer token")
	operatorTokensEnv := flag.String("operator-tokens", envOr("SAGAD_OPERATOR_TOKENS", ""), "Comma-separated operator_id=token pairs")
	operatorTokensFile := flag.String("operator-tokens-file", envOr("SAGAD_OPERATOR_TOKENS_FILE", ""), "Optional file containing comma/newline-separated operator_id=token pairs")
	devInsecure := flag.Bool("dev-insecure-no-auth", false, "Disable bearer auth for local development only")
	allowPrivate := flag.Bool("allow-private-network", false, "Allow private/loopback HTTP targets (local dev/tests only)")
	allowedOrigins := flag.String("allowed-origins", envOr("SAGAD_ALLOWED_ORIGINS", ""), "Comma-separated browser Origin allowlist")
	webhookURL := flag.String("gate-webhook-url", envOr("SAGAD_GATE_WEBHOOK_URL", ""), "Optional approval gate webhook URL")
	webhookSecretEnv := flag.String("gate-webhook-secret-env", "SAGAD_GATE_WEBHOOK_SECRET", "Env var containing gate webhook HMAC secret")
	leaseTTL := flag.Duration("lease-ttl", 30*time.Second, "Step execution lease TTL")
	reaperInterval := flag.Duration("reaper-interval", 5*time.Second, "Expired lease reaper poll interval")
	tlsCert := flag.String("tls-cert", envOr("SAGAD_TLS_CERT", ""), "TLS certificate file for Agent MCP HTTP listener (enforces TLS 1.3)")
	tlsKey := flag.String("tls-key", envOr("SAGAD_TLS_KEY", ""), "TLS private key file for Agent MCP HTTP listener")
	adminTLSCert := flag.String("admin-tls-cert", envOr("SAGAD_ADMIN_TLS_CERT", ""), "TLS certificate file for Admin gRPC listener (enforces TLS 1.3)")
	adminTLSKey := flag.String("admin-tls-key", envOr("SAGAD_ADMIN_TLS_KEY", ""), "TLS private key file for Admin gRPC listener")
	anchorFile := flag.String("audit-anchor-file", envOr("SAGAD_AUDIT_ANCHOR_FILE", ""), "Optional append-only JSONL off-server audit anchor file")
	anchorWebhook := flag.String("audit-anchor-webhook", envOr("SAGAD_AUDIT_ANCHOR_WEBHOOK", ""), "Optional SSRF-checked HTTPS webhook URL for off-server audit anchoring")
	metricsAddr := flag.String("metrics-addr", envOr("SAGAD_METRICS_ADDR", ""), "Optional Prometheus /metrics listen address (disabled when empty)")
	requireVerified := flag.Bool("require-verified-manifests", envOr("SAGAD_REQUIRE_VERIFIED_MANIFESTS", "") == "true", "Fail closed if any write manifest is unverified or modified after stamping")
	watchOnly := flag.Bool("watch-only", envOr("SAGAD_WATCH_ONLY", "") == "true", "Run in non-blocking Watch-Only Shadow Mode (record write coverage without blocking traffic)")
	watchUpstream := flag.String("watch-upstream", envOr("SAGAD_WATCH_UPSTREAM", ""), "Upstream HTTP/MCP URL for Watch-Only Shadow Mode")
	watchDB := flag.String("watch-db", envOr("SAGAD_WATCH_DB", "sagad-watch.db"), "SQLite WAL database path for Watch-Only Shadow Mode telemetry")
	undoBreakerThresholdStr := flag.String("undo-breaker-threshold", envOr("SAGAD_UNDO_BREAKER_THRESHOLD", "3"), "Consecutive undo failures before tripping tool circuit breaker (must be >= 1)")
	flag.Parse()

	breakerThreshold, err := strconv.Atoi(strings.TrimSpace(*undoBreakerThresholdStr))
	if err != nil || breakerThreshold < 1 {
		slog.Error("invalid --undo-breaker-threshold / SAGAD_UNDO_BREAKER_THRESHOLD (must be >= 1)", "value", *undoBreakerThresholdStr)
		os.Exit(1)
	}

	if *showVersion {
		fmt.Println(versionString())
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	if *watchOnly {
		if (*tlsCert == "") != (*tlsKey == "") {
			logger.Error("both --tls-cert and --tls-key must be provided together")
			os.Exit(1)
		}
		if err := runWatchOnlyDaemon(logger, *agentAddr, *watchUpstream, *watchDB, *manifestsDir, *tlsCert, *tlsKey); err != nil {
			logger.Error("watch-only mode failed", "error", err)
			os.Exit(1)
		}
		return
	}

	rawAgentTokens := *agentTokensEnv
	if *agentTokensFile != "" {
		clean := filepath.Clean(*agentTokensFile)
		root, err := os.OpenRoot(filepath.Dir(clean))
		if err != nil {
			logger.Error("failed to open agent tokens dir", "path", *agentTokensFile, "error", err)
			os.Exit(1)
		}
		data, readErr := root.ReadFile(filepath.Base(clean))
		_ = root.Close()
		if readErr != nil {
			logger.Error("failed to read agent tokens file", "path", *agentTokensFile, "error", readErr)
			os.Exit(1)
		}
		rawAgentTokens = strings.ReplaceAll(string(data), "\n", ",")
	}
	parsedAgentTokens, err := gateway.ParseAgentTokens(rawAgentTokens)
	if err != nil {
		logger.Error("invalid agent tokens config", "error", err)
		os.Exit(1)
	}

	rawOperatorTokens := *operatorTokensEnv
	if *operatorTokensFile != "" {
		clean := filepath.Clean(*operatorTokensFile)
		root, rootErr := os.OpenRoot(filepath.Dir(clean))
		if rootErr != nil {
			logger.Error("failed to open operator tokens dir", "path", *operatorTokensFile, "error", rootErr)
			os.Exit(1)
		}
		data, readErr := root.ReadFile(filepath.Base(clean))
		_ = root.Close()
		if readErr != nil {
			logger.Error("failed to read operator tokens file", "path", *operatorTokensFile, "error", readErr)
			os.Exit(1)
		}
		rawOperatorTokens = strings.ReplaceAll(string(data), "\n", ",")
	}
	parsedOperatorTokens, err := gateway.ParseOperatorTokens(rawOperatorTokens)
	if err != nil {
		logger.Error("invalid operator tokens config", "error", err)
		os.Exit(1)
	}

	authCfg := gateway.AuthConfig{
		AgentToken:        os.Getenv(*agentTokenEnv),
		AgentTokens:       parsedAgentTokens,
		OperatorToken:     os.Getenv(*operatorTokenEnv),
		OperatorTokens:    parsedOperatorTokens,
		DevInsecureNoAuth: *devInsecure,
	}
	if err := authCfg.Validate(); err != nil {
		logger.Error("auth configuration rejected", "error", err)
		os.Exit(1)
	}

	signingKey := []byte(os.Getenv(*signingKeyEnv))
	rec, err := audit.NewChainRecorder(signingKey)
	if err != nil {
		logger.Error("invalid audit signing key", "env", *signingKeyEnv, "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var store ledger.LedgerStore
	switch strings.ToLower(*dbDriver) {
	case "sqlite":
		store, err = ledger.NewSQLiteStore(ctx, *dbDSN)
	case "postgres":
		store, err = ledger.NewPostgresStore(ctx, *dbDSN)
	default:
		logger.Error("unsupported db driver", "driver", *dbDriver)
		os.Exit(1)
	}
	if err != nil {
		logger.Error("failed to open run-ledger", "driver", *dbDriver, "error", err)
		os.Exit(1)
	}
	defer func() { _ = store.Close() }()

	if err := store.MigrateUp(ctx); err != nil {
		logger.Error("failed to apply ledger migrations", "error", err)
		os.Exit(1)
	}

	manifests, err := sim.LoadManifestDir(*manifestsDir)
	if err != nil {
		logger.Error("failed to load OCS manifests", "dir", *manifestsDir, "error", err)
		os.Exit(1)
	}
	if *requireVerified {
		for name, m := range manifests {
			if m.Spec.Reversibility == ocs.ReversibilityReadOnly {
				continue
			}
			if err := ocs.CheckManifestVerified(m); err != nil {
				logger.Error("manifest failed verification gate", "tool", name, "error", err)
				os.Exit(1)
			}
		}
	}

	polCfg := policy.DefaultFailClosedPolicy()
	if *policyPath != "" {
		polCfg, err = policy.LoadFile(*policyPath)
		if err != nil {
			logger.Error("failed to load policy file", "path", *policyPath, "error", err)
			os.Exit(1)
		}
	}
	pe, err := policy.NewEngine(polCfg, manifests)
	if err != nil {
		logger.Error("failed to compile policy engine", "error", err)
		os.Exit(1)
	}

	if (*tlsCert == "") != (*tlsKey == "") {
		logger.Error("both --tls-cert and --tls-key must be provided together")
		os.Exit(1)
	}
	if (*adminTLSCert == "") != (*adminTLSKey == "") {
		logger.Error("both --admin-tls-cert and --admin-tls-key must be provided together")
		os.Exit(1)
	}

	var anchors []audit.AuditAnchor
	if *anchorFile != "" {
		anchors = append(anchors, audit.NewFileAnchor(*anchorFile))
	}
	if *anchorWebhook != "" {
		wh, whErr := audit.NewWebhookAnchor(*anchorWebhook, signingKey, *allowPrivate)
		if whErr != nil {
			logger.Error("invalid audit anchor webhook", "error", whErr)
			os.Exit(1)
		}
		anchors = append(anchors, wh)
	}
	var anchorSink audit.AuditAnchor
	if len(anchors) == 1 {
		anchorSink = anchors[0]
	} else if len(anchors) > 1 {
		anchorSink = audit.NewMultiAnchor(anchors...)
	}

	metricsReg := gateway.NewMetrics()

	workerID := *workerIDFlag
	if workerID == "" {
		workerID = gateway.GenerateWorkerID()
	}
	coord := saga.NewCoordinator(store, rec)
	compRunner := runner.NewRunner(runner.EnvSecretProvider{})
	compRunner.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: *allowPrivate}))
	mcpDriver := runner.NewMCPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: *allowPrivate})
	defer func() { _ = mcpDriver.Close() }()
	compRunner.RegisterDriver(ocs.DriverMCP, mcpDriver)
	pgDriver := runner.NewPostgresDriverManager()
	defer pgDriver.Close()
	compRunner.RegisterDriver(ocs.DriverPostgres, pgDriver)

	gateSvc := gate.NewService(gate.Config{
		WebhookURL:          *webhookURL,
		WebhookSecret:       []byte(os.Getenv(*webhookSecretEnv)),
		AllowPrivateNetwork: *allowPrivate,
	}, store, coord)

	exec, err := gateway.NewExecutor(store, coord, pe, compRunner, gateSvc, manifests).
		WithLeaseTTL(*leaseTTL).
		WithWorkerID(workerID).
		WithMetrics(metricsReg).
		WithAuditAnchor(anchorSink, signingKey).
		WithUndoBreakerThreshold(breakerThreshold)
	if err != nil {
		logger.Error("invalid executor configuration", "error", err)
		os.Exit(1)
	}
	worker := outbox.NewWorker(outbox.Config{WorkerID: workerID + "-outbox", Logger: logger}, store, coord, compRunner, manifests)

	var origins []string
	if *allowedOrigins != "" {
		for _, o := range strings.Split(*allowedOrigins, ",") {
			if trimmed := strings.TrimSpace(o); trimmed != "" {
				origins = append(origins, trimmed)
			}
		}
	}
	mcpHandler := gateway.NewMCPHandler(exec, manifests, origins)
	agentSrv := &http.Server{
		Addr:              *agentAddr,
		Handler:           authCfg.AgentAuthMiddleware(mcpHandler),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}

	grpcOpts := []grpc.ServerOption{grpc.UnaryInterceptor(authCfg.AdminUnaryInterceptor())}
	if *adminTLSCert != "" {
		adminCert, certErr := tls.LoadX509KeyPair(*adminTLSCert, *adminTLSKey)
		if certErr != nil {
			logger.Error("failed to load admin TLS key pair", "error", certErr)
			os.Exit(1)
		}
		grpcOpts = append(grpcOpts, grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{adminCert},
		})))
	}
	adminSrv := gateway.NewAdminServer(store, exec, gateSvc, signingKey)
	grpcSrv := grpc.NewServer(grpcOpts...)
	gateway.RegisterAdminServer(grpcSrv, adminSrv)

	var adminHTTPSrv *http.Server
	if strings.TrimSpace(*adminHTTPAddr) != "" {
		if strings.TrimSpace(*adminHTTPAddr) == strings.TrimSpace(*agentAddr) {
			logger.Error("--admin-http-addr must not share --agent-addr (Agent MCP listener)")
			os.Exit(1)
		}
		adminHTTPSrv = &http.Server{
			Addr:              strings.TrimSpace(*adminHTTPAddr),
			Handler:           gateway.NewAdminHTTPHandler(adminSrv, authCfg),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
		}
	}

	var metricsSrv *http.Server
	if *metricsAddr != "" {
		metricsSrv = &http.Server{
			Addr:              *metricsAddr,
			Handler:           metricsReg,
			ReadHeaderTimeout: 5 * time.Second,
		}
	}

	network, listenAddr := "tcp", *adminAddr
	if strings.HasPrefix(*adminAddr, "unix://") {
		network = "unix"
		listenAddr = strings.TrimPrefix(*adminAddr, "unix://")
	}
	adminLis, err := net.Listen(network, listenAddr)
	if err != nil {
		logger.Error("failed to listen on admin addr", "addr", *adminAddr, "error", err)
		os.Exit(1)
	}

	go worker.Run(ctx)
	go func() {
		interval := *reaperInterval
		if interval <= 0 {
			interval = 5 * time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := exec.ReapExpiredLeases(ctx); err != nil && ctx.Err() == nil {
					logger.Error("lease reaper failed", "error", err)
				}
			}
		}
	}()
	go func() {
		logger.Info("sagad agent HTTP listening", "addr", *agentAddr, "mcp_version", gateway.MCPProtocolVersion, "tls", *tlsCert != "")
		var serveErr error
		if *tlsCert != "" {
			serveErr = agentSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			serveErr = agentSrv.ListenAndServe()
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			logger.Error("agent HTTP server failed", "error", serveErr)
		}
	}()
	if adminHTTPSrv != nil {
		go func() {
			logger.Info("sagad admin HTTP decision card listening", "addr", adminHTTPSrv.Addr, "tls", *adminTLSCert != "")
			var serveErr error
			if *adminTLSCert != "" {
				serveErr = adminHTTPSrv.ListenAndServeTLS(*adminTLSCert, *adminTLSKey)
			} else {
				serveErr = adminHTTPSrv.ListenAndServe()
			}
			if serveErr != nil && serveErr != http.ErrServerClosed {
				logger.Error("admin HTTP server failed", "error", serveErr)
			}
		}()
	}
	if metricsSrv != nil {
		go func() {
			logger.Info("sagad metrics HTTP listening", "addr", *metricsAddr)
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Error("metrics HTTP server failed", "error", err)
			}
		}()
	}
	go func() {
		logger.Info("sagad admin gRPC listening", "addr", *adminAddr, "tls", *adminTLSCert != "")
		if err := grpcSrv.Serve(adminLis); err != nil {
			logger.Error("admin gRPC server failed", "error", err)
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down sagad gracefully")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = agentSrv.Shutdown(shutdownCtx)
	if adminHTTPSrv != nil {
		_ = adminHTTPSrv.Shutdown(shutdownCtx)
	}
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutdownCtx)
	}
	grpcSrv.GracefulStop()
}

func runWatchOnlyDaemon(logger *slog.Logger, listenAddr, upstream, dbPath, manifestsDir, tlsCert, tlsKey string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := watch.OpenStore(ctx, dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	manifests := map[string]*ocs.Manifest{}
	if manifestsDir != "" {
		if info, statErr := os.Stat(manifestsDir); statErr == nil && info.IsDir() {
			if loaded, loadErr := sim.LoadManifestDir(manifestsDir); loadErr == nil {
				manifests = loaded
			}
		}
	}

	proxy, err := watch.NewProxy(upstream, store, manifests)
	if err != nil {
		return err
	}
	defer func() {
		flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = proxy.Close(flushCtx)
	}()

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("sagad watch-only shadow proxy listening", "addr", listenAddr, "upstream", upstream, "db", dbPath, "tls", tlsCert != "")
		var serveErr error
		if tlsCert != "" {
			serveErr = srv.ListenAndServeTLS(tlsCert, tlsKey)
		} else {
			serveErr = srv.ListenAndServe()
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			errCh <- serveErr
		}
	}()

	select {
	case serveErr := <-errCh:
		return serveErr
	case <-ctx.Done():
	}
	logger.Info("shutting down sagad watch-only proxy gracefully")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
