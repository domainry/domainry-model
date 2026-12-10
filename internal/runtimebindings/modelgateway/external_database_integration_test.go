package modelgateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/domainry/domainry-orm/sqlhost"
	"github.com/domainry/praxis-llm-gateway/internal/composition/databasehost"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestExternalDatabaseModelGatewayContract(t *testing.T) {
	tests := []struct {
		name      string
		driver    string
		dsnEnv    string
		schemaEnv string
	}{
		{name: "postgres", driver: "postgres", dsnEnv: "PRAXIS_LLM_GATEWAY_TEST_POSTGRES_DSN", schemaEnv: "PRAXIS_LLM_GATEWAY_TEST_POSTGRES_SCHEMA"},
		{name: "mysql", driver: "mysql", dsnEnv: "PRAXIS_LLM_GATEWAY_TEST_MYSQL_DSN"},
		{name: "tidb", driver: "tidb", dsnEnv: "PRAXIS_LLM_GATEWAY_TEST_TIDB_DSN"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dsn := os.Getenv(test.dsnEnv)
			if dsn == "" {
				t.Skip("external database DSN is not configured")
			}
			host, err := databasehost.Open(t.Context(), databasehost.Config{
				Driver: test.driver, DSN: dsn, Schema: os.Getenv(test.schemaEnv),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer host.Close()
			coordinator, err := databasehost.NewMigrationCoordinator(host)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := ApplyMigrations(t.Context(), coordinator, host.Database(), host.Profile(), host.Renderer()); err != nil {
					t.Fatal(err)
				}
			}
			runExternalConfigurationContract(t, host)
			runExternalLedgerContract(t, host)
			runExternalLimiterContract(t, host)
			runExternalManagementRateLimitContract(t, host)
		})
	}
}

func runExternalConfigurationContract(t *testing.T, host *databasehost.Host) {
	t.Helper()
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := NewSQLRouteResolver(host.Database(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	now := configurationWriterTestTime()
	connectionA := configurationConnection("tenant-a")
	if _, err := publishConnectionDirect(t, writer, connectionA, "mutation-connection-1", now); err != nil {
		t.Fatal(err)
	}
	pricingA := domain.PricingRevisionRecord{
		TenantID: "tenant-a", Pricing: configurationPricing("pricing-1"), Status: pricingRevisionPublished, Revision: 1,
	}
	if _, err := publishPricingDirect(t, writer, pricingA, "mutation-pricing-1", now); err != nil {
		t.Fatal(err)
	}
	foreignRoute := configurationRoute("tenant-b", "route-1")
	if _, err := publishRouteDirect(t, writer, foreignRoute, 0, "mutation-route-with-foreign-dependencies", now); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("cross-tenant dependency error=%v", err)
	}
	if _, err := publishRouteDirect(t, writer, configurationRoute("tenant-a", "route-1"), 0, "mutation-route-1", now); err != nil {
		t.Fatal(err)
	}

	connectionB := configurationConnection("tenant-b")
	connectionB.CredentialSecretID = "secret-b"
	connectionB.CredentialGrantID = "grant-b"
	if _, err := publishConnectionDirect(t, writer, connectionB, "mutation-connection-1", now); err != nil {
		t.Fatal(err)
	}
	pricingB := pricingA
	pricingB.TenantID = "tenant-b"
	if _, err := publishPricingDirect(t, writer, pricingB, "mutation-pricing-1", now); err != nil {
		t.Fatal(err)
	}
	if _, err := publishRouteDirect(t, writer, foreignRoute, 0, "mutation-route-1", now); err != nil {
		t.Fatal(err)
	}

	decisionA, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "primary", "route-1")
	if err != nil || decisionA.TenantID != "tenant-a" || decisionA.CredentialSecretID != "secret-a" {
		t.Fatalf("tenant-a decision=%#v error=%v", decisionA, err)
	}
	decisionB, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-b"), "primary", "route-1")
	if err != nil || decisionB.TenantID != "tenant-b" || decisionB.CredentialSecretID != "secret-b" {
		t.Fatalf("tenant-b decision=%#v error=%v", decisionB, err)
	}
}

func runExternalLedgerContract(t *testing.T, host *databasehost.Host) {
	t.Helper()
	ledger, err := NewSQLLedger(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	ledger.clock = func() time.Time { return now }
	attemptA := validAttempt()
	attemptB := attemptA
	attemptB.TenantID = "tenant-b"
	attemptB.UserID = "user-b"
	attemptB.RuntimeID = "runtime-b"
	completionA := validCompletion()
	completionB := completionA
	completionB.TenantID = "tenant-b"
	for _, attempt := range []domain.InvocationAttempt{attemptA, attemptB} {
		if err := ledger.Begin(t.Context(), attempt); err != nil {
			t.Fatal(err)
		}
	}
	for _, completion := range []domain.InvocationCompletion{completionA, completionB} {
		if err := ledger.Complete(t.Context(), completion); err != nil {
			t.Fatal(err)
		}
	}

	type claimResult struct {
		worker    string
		envelopes []domain.SettlementEnvelope
		err       error
	}
	results := make(chan claimResult, 2)
	var wait sync.WaitGroup
	for _, worker := range []string{"worker-a", "worker-b"} {
		wait.Add(1)
		go func(worker string) {
			defer wait.Done()
			envelopes, claimErr := ledger.ClaimSettlements(context.Background(), worker, now, time.Minute, 10)
			results <- claimResult{worker: worker, envelopes: envelopes, err: claimErr}
		}(worker)
	}
	wait.Wait()
	close(results)
	owners := map[string]string{}
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		for _, envelope := range result.envelopes {
			key := envelope.Attempt.TenantID + "\x00" + envelope.Attempt.RequestID
			if envelope.Completion.TenantID != envelope.Attempt.TenantID || owners[key] != "" {
				t.Fatalf("invalid or duplicate settlement envelope=%#v owners=%#v", envelope, owners)
			}
			owners[key] = result.worker
		}
	}
	if len(owners) != 2 || owners["tenant-a\x00request-1"] == "" || owners["tenant-b\x00request-1"] == "" {
		t.Fatalf("settlement owners=%#v", owners)
	}
	if err := ledger.MarkSettlementSettled(t.Context(), "tenant-c", "request-1", owners["tenant-a\x00request-1"], now); !errors.Is(err, domain.ErrInvocationConflict) {
		t.Fatalf("cross-tenant acknowledgement error=%v", err)
	}
	if err := ledger.MarkSettlementSettled(t.Context(), "tenant-b", "request-1", "wrong-worker", now); !errors.Is(err, domain.ErrInvocationConflict) {
		t.Fatalf("wrong worker acknowledgement error=%v", err)
	}
	for _, tenantID := range []string{"tenant-a", "tenant-b"} {
		if err := ledger.MarkSettlementSettled(t.Context(), tenantID, "request-1", owners[tenantID+"\x00request-1"], now); err != nil {
			t.Fatal(err)
		}
	}
	remaining, err := ledger.ClaimSettlements(t.Context(), "worker-c", now.Add(2*time.Minute), time.Minute, 10)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("settled outbox remaining=%#v error=%v", remaining, err)
	}
}

func runExternalLimiterContract(t *testing.T, host *databasehost.Host) {
	t.Helper()
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	limiter, err := NewSQLInvocationLimiter(host.Database(), host.Profile(), host.Renderer(), host.Driver())
	if err != nil {
		t.Fatal(err)
	}
	limiter.now = func(context.Context, sqlhost.DBTX) (time.Time, error) { return now, nil }
	const concurrentLimit = 3
	const contenders = 20
	results := make(chan error, contenders)
	var wait sync.WaitGroup
	for index := range contenders {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			request := validLimitRequest("tenant-limit", fmt.Sprintf("request-%02d", index))
			request.Limits.MaxRequestsPerMinute = contenders
			request.Limits.MaxConcurrentInvocations = concurrentLimit
			_, acquireErr := limiter.Acquire(context.Background(), request)
			results <- acquireErr
		}(index)
	}
	wait.Wait()
	close(results)
	allowed, limited := 0, 0
	for acquireErr := range results {
		switch {
		case acquireErr == nil:
			allowed++
		case errors.Is(acquireErr, domain.ErrInvocationConcurrency):
			limited++
		default:
			t.Fatalf("unexpected concurrent permit error=%v", acquireErr)
		}
	}
	if allowed != concurrentLimit || limited != contenders-concurrentLimit {
		t.Fatalf("allowed=%d limited=%d", allowed, limited)
	}

	requestA := validLimitRequest("tenant-isolation-a", "same-request")
	requestA.Limits.MaxConcurrentInvocations = 1
	permitA, err := limiter.Acquire(t.Context(), requestA)
	if err != nil {
		t.Fatal(err)
	}
	requestB := validLimitRequest("tenant-isolation-b", "same-request")
	requestB.Limits.MaxConcurrentInvocations = 1
	if _, err := limiter.Acquire(t.Context(), requestB); err != nil {
		t.Fatalf("tenant-local request ID error=%v", err)
	}
	tampered := permitA
	tampered.TenantID = "tenant-isolation-c"
	if err := limiter.Release(t.Context(), tampered); err != nil {
		t.Fatal(err)
	}
	otherA := requestA
	otherA.RequestID = "other-request"
	if _, err := limiter.Acquire(t.Context(), otherA); !errors.Is(err, domain.ErrInvocationConcurrency) {
		t.Fatalf("cross-tenant release changed tenant-a permit: %v", err)
	}
}

func runExternalManagementRateLimitContract(t *testing.T, host *databasehost.Host) {
	t.Helper()
	now := time.Date(2026, time.December, 8, 0, 0, 10, 0, time.UTC)
	limiter, err := NewSQLManagementRateLimiter(host.Database(), host.Profile(), host.Renderer(), host.Driver())
	if err != nil {
		t.Fatal(err)
	}
	limiter.now = func(context.Context, sqlhost.DBTX) (time.Time, error) { return now, nil }
	const maximum = 3
	const contenders = 20
	type rateLimitResult struct {
		decision domain.ManagementRateLimitDecision
		err      error
	}
	results := make(chan rateLimitResult, contenders)
	var wait sync.WaitGroup
	for range contenders {
		wait.Add(1)
		go func() {
			defer wait.Done()
			request := validManagementRateLimitRequest("tenant-management", "user-management", "route.publish")
			request.MaximumRequests = maximum
			decision, allowErr := limiter.AllowManagementRequest(context.Background(), request)
			results <- rateLimitResult{decision: decision, err: allowErr}
		}()
	}
	wait.Wait()
	close(results)
	allowed, limited := 0, 0
	for result := range results {
		if result.err != nil {
			t.Fatalf("management rate limit error=%v", result.err)
		}
		if result.decision.Allowed {
			allowed++
		} else {
			limited++
		}
	}
	if allowed != maximum || limited != contenders-maximum {
		t.Fatalf("management allowed=%d limited=%d", allowed, limited)
	}
	independent := validManagementRateLimitRequest("tenant-management-other", "user-management", "route.publish")
	independent.MaximumRequests = 1
	decision, err := limiter.AllowManagementRequest(t.Context(), independent)
	if err != nil || !decision.Allowed {
		t.Fatalf("tenant-isolated management decision=%#v error=%v", decision, err)
	}
}
