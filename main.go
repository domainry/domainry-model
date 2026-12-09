package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/domainry/praxis-identity/serviceidentity"
	"github.com/domainry/praxis-llm-gateway/internal/composition/databasehost"
	"github.com/domainry/praxis-llm-gateway/internal/composition/identityclient"
	"github.com/domainry/praxis-llm-gateway/internal/composition/runtimeprincipal"
	"github.com/domainry/praxis-llm-gateway/internal/composition/settlementworker"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
	"github.com/domainry/praxis-llm-gateway/internal/httpapi"
	modelgatewayhttp "github.com/domainry/praxis-llm-gateway/internal/httpapi/modelgateway"
	modelgatewayruntime "github.com/domainry/praxis-llm-gateway/internal/runtimebindings/modelgateway"
)

const servicePort = "31940"

func main() {
	if err := run(); err != nil {
		slog.Error("praxis-llm-gateway stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	startupContext, cancelStartup := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelStartup()
	config, err := databasehost.ConfigFromEnvironment()
	if err != nil {
		return err
	}
	host, err := databasehost.Open(startupContext, config)
	if err != nil {
		return err
	}
	defer host.Close()
	coordinator, err := databasehost.NewMigrationCoordinator(host)
	if err != nil {
		return err
	}
	if err := modelgatewayruntime.ApplyMigrations(startupContext, coordinator, host.Database(), host.Profile(), host.Renderer()); err != nil {
		return err
	}
	identityConfig, err := identityclient.ConfigFromEnvironment()
	if err != nil {
		return err
	}
	identity, err := identityclient.Open(startupContext, identityConfig)
	if err != nil {
		return err
	}
	defer identity.Close(context.Background())
	serviceIdentity, err := serviceidentity.NewClient(serviceidentity.ClientConfig{
		Endpoint: identityConfig.Endpoint, ApplicationKey: domain.GatewayAudience,
		KeyID:           strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_WORKLOAD_KEY_ID")),
		PrivateKeyFile:  strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_WORKLOAD_PRIVATE_KEY_FILE")),
		Development:     identityConfig.Development,
		DevelopmentHost: strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_DEVELOPMENT_IDENTITY_HOST")),
	})
	if err != nil {
		return err
	}
	if err := identityclient.ReconcilePermissions(startupContext, serviceIdentity, identityConfig.CatalogTenantID); err != nil {
		return err
	}
	origins, err := modelgatewayhttp.ParseAllowedOrigins(
		strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_MANAGEMENT_ORIGINS")), identityConfig.Development,
	)
	if err != nil {
		return err
	}
	writer, err := modelgatewayruntime.NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		return err
	}
	reader, err := modelgatewayruntime.NewSQLConfigurationReader(host.Database(), host.Renderer())
	if err != nil {
		return err
	}
	auditor, err := modelgatewayruntime.NewSQLManagementSecurityAudit(host.Database(), host.Renderer())
	if err != nil {
		return err
	}
	rateLimiter, err := modelgatewayruntime.NewSQLManagementRateLimiter(host.Database(), host.Profile(), host.Renderer(), host.Driver())
	if err != nil {
		return err
	}
	management, err := modelgatewayhttp.NewManagement(modelgatewayhttp.Dependencies{
		Authenticator: identity.Authenticator(), Authorization: identity.Authorization(),
		Writer: writer, Reader: reader, Auditor: auditor, RateLimiter: rateLimiter, Clock: modelgatewayhttp.SystemClock(),
		AllowedOrigins: origins, Development: identityConfig.Development,
	})
	if err != nil {
		return err
	}
	tokenSource, err := modelgatewayruntime.NewPraxisServiceTokenSource(serviceIdentity)
	if err != nil {
		return err
	}
	workspaceClient, err := modelgatewayruntime.NewControlWorkspaceClient(startupContext, modelgatewayruntime.ControlWorkspaceClientConfig{
		Endpoint: strings.TrimSpace(os.Getenv("PRAXIS_CONTROL_SERVICE_ENDPOINT")), Development: identityConfig.Development,
		DevelopmentHost: strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_DEVELOPMENT_CONTROL_HOST")),
	}, tokenSource)
	if err != nil {
		return err
	}
	defer workspaceClient.CloseIdleConnections()
	secretClient, err := modelgatewayruntime.NewSecretClient(startupContext, modelgatewayruntime.SecretClientConfig{
		Endpoint: strings.TrimSpace(os.Getenv("PRAXIS_SECRET_ENDPOINT")), Development: identityConfig.Development,
		DevelopmentHost: strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_DEVELOPMENT_SECRET_HOST")),
	}, tokenSource)
	if err != nil {
		return err
	}
	defer secretClient.CloseIdleConnections()
	usageClient, err := modelgatewayruntime.NewUsageClient(startupContext, modelgatewayruntime.UsageClientConfig{
		Endpoint: strings.TrimSpace(os.Getenv("PRAXIS_LLM_USAGE_ENDPOINT")), Development: identityConfig.Development,
		DevelopmentHost: strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_DEVELOPMENT_USAGE_HOST")),
	}, tokenSource)
	if err != nil {
		return err
	}
	defer usageClient.CloseIdleConnections()
	contextClient, err := modelgatewayruntime.NewContextClient(startupContext, modelgatewayruntime.ContextClientConfig{
		Endpoint: strings.TrimSpace(os.Getenv("PRAXIS_LLM_GUARD_ENDPOINT")), Development: identityConfig.Development,
		DevelopmentHost: strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_DEVELOPMENT_GUARD_HOST")),
	}, tokenSource)
	if err != nil {
		return err
	}
	defer contextClient.CloseIdleConnections()
	routes, err := modelgatewayruntime.NewSQLRouteResolver(host.Database(), host.Renderer())
	if err != nil {
		return err
	}
	ledger, err := modelgatewayruntime.NewSQLLedger(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		return err
	}
	limiter, err := modelgatewayruntime.NewSQLInvocationLimiter(host.Database(), host.Profile(), host.Renderer(), host.Driver())
	if err != nil {
		return err
	}
	replay, err := modelgatewayruntime.NewSQLRuntimeReplayStore(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		return err
	}
	runtimeAuthenticator, err := runtimeprincipal.Open(runtimeprincipal.Config{
		Issuer:                strings.TrimSpace(os.Getenv("PRAXIS_IDENTITY_RUNTIME_ISSUER")),
		TrustBundleFile:       strings.TrimSpace(os.Getenv("PRAXIS_IDENTITY_TRUST_BUNDLE_FILE")),
		Development:           identityConfig.Development,
		DevelopmentIssuerHost: strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_DEVELOPMENT_IDENTITY_HOST")),
		DevelopmentHTTPHost:   strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_DEVELOPMENT_PUBLIC_HOST")),
	}, replay)
	if err != nil {
		return err
	}
	clock := modelgatewayhttp.SystemClock()
	transport := modelgatewayruntime.NewTransport()
	defer transport.CloseIdleConnections()
	dataPlane, err := httpapi.NewModelDataPlane(httpapi.ModelDataPlaneConfig{
		CanonicalOrigin: strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_PUBLIC_ORIGIN")),
		Development:     identityConfig.Development,
		DevelopmentHost: strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_DEVELOPMENT_PUBLIC_HOST")),
		Authenticator:   runtimeAuthenticator,
		Invoke: func(ctx context.Context, input handlers.InvokeInput) (domain.ProviderResult, error) {
			return handlers.Invoke(ctx, workspaceClient, routes, modelgatewayruntime.Meter{}, contextClient, usageClient, ledger, limiter, secretClient, transport, clock, input)
		},
	})
	if err != nil {
		return err
	}
	workerID := strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_SETTLEMENT_WORKER_ID"))
	worker, err := settlementworker.New(ledger, usageClient, clock, settlementworker.Config{
		Dispatch: handlers.SettlementDispatchConfig{
			WorkerID: workerID, Lease: time.Minute, Limit: 32,
			RetryBase: 5 * time.Second, MaxRetryDelay: 5 * time.Minute,
		},
		PollInterval: 500 * time.Millisecond, ErrorBackoff: 2 * time.Second,
	})
	if err != nil {
		return err
	}
	health := httpapi.NewHealth(host.Ping)
	router := http.NewServeMux()
	router.Handle("/live", health)
	router.Handle("/ready", health)
	router.Handle("/api/model-management/v1/", management)
	router.Handle("/api/llm/", dataPlane)
	server := &http.Server{
		Addr:              net.JoinHostPort(environment("PRAXIS_LLM_GATEWAY_BIND_HOST", "0.0.0.0"), servicePort),
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	shutdownContext, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	workerErrors := make(chan error, 1)
	go func() {
		if workerErr := worker.Run(shutdownContext); workerErr != nil {
			workerErrors <- workerErr
			stop()
			return
		}
		workerErrors <- nil
	}()
	go func() {
		<-shutdownContext.Done()
		context, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(context)
	}()
	slog.Info("praxis-llm-gateway listening", "address", server.Addr)
	serverErr := server.ListenAndServe()
	stop()
	workerErr := <-workerErrors
	if serverErr != nil && !errors.Is(serverErr, http.ErrServerClosed) {
		return serverErr
	}
	if workerErr != nil {
		return workerErr
	}
	return nil
}

func environment(name, fallback string) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	return value
}
