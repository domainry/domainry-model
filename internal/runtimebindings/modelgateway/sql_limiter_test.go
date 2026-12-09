package modelgateway

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/domainry/domainry-orm/sqlhost"
	"github.com/domainry/praxis-llm-gateway/internal/composition/databasehost"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestSQLInvocationLimiterEnforcesRateAndConcurrencyWithoutReservation(t *testing.T) {
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	limiter := openTestLimiter(t, &now)
	request := validLimitRequest("tenant-a", "request-1")
	request.Limits.MaxRequestsPerMinute = 2
	request.Limits.MaxConcurrentInvocations = 1

	first, err := limiter.Acquire(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := limiter.Acquire(t.Context(), request)
	if err != nil || replay != first {
		t.Fatalf("exact active replay=%#v error=%v", replay, err)
	}
	secondRequest := request
	secondRequest.RequestID = "request-2"
	if _, err := limiter.Acquire(t.Context(), secondRequest); !errors.Is(err, domain.ErrInvocationConcurrency) {
		t.Fatalf("concurrency error=%v", err)
	}
	if err := limiter.Release(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	second, err := limiter.Acquire(t.Context(), secondRequest)
	if err != nil {
		t.Fatalf("concurrency rejection consumed rate capacity: %v", err)
	}
	if err := limiter.Release(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	thirdRequest := request
	thirdRequest.RequestID = "request-3"
	if _, err := limiter.Acquire(t.Context(), thirdRequest); !errors.Is(err, domain.ErrInvocationRateLimited) {
		t.Fatalf("rate error=%v", err)
	}
	now = now.Add(time.Minute)
	if _, err := limiter.Acquire(t.Context(), thirdRequest); err != nil {
		t.Fatalf("new rate window error=%v", err)
	}
}

func TestSQLInvocationLimiterScopesPermitsByTenantAndRoute(t *testing.T) {
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	limiter := openTestLimiter(t, &now)
	tenantA := validLimitRequest("tenant-a", "same-request")
	tenantA.Limits.MaxConcurrentInvocations = 1
	tenantB := validLimitRequest("tenant-b", "same-request")
	tenantB.Limits.MaxConcurrentInvocations = 1
	permitA, err := limiter.Acquire(t.Context(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := limiter.Acquire(t.Context(), tenantB); err != nil {
		t.Fatalf("same request ID in another tenant was rejected: %v", err)
	}
	tampered := permitA
	tampered.TenantID = "tenant-b"
	if err := limiter.Release(t.Context(), tampered); err != nil {
		t.Fatal(err)
	}
	otherA := tenantA
	otherA.RequestID = "request-a-2"
	if _, err := limiter.Acquire(t.Context(), otherA); !errors.Is(err, domain.ErrInvocationConcurrency) {
		t.Fatalf("cross-tenant release removed tenant-a permit: %v", err)
	}
	otherRoute := validLimitRequest("tenant-a", "request-other-route")
	otherRoute.RouteKey = "secondary"
	otherRoute.RouteRevision = "route-revision-2"
	if _, err := limiter.Acquire(t.Context(), otherRoute); err != nil {
		t.Fatalf("independent route was limited: %v", err)
	}
}

func TestSQLInvocationLimiterRecoversCrashedPermitAfterExpiry(t *testing.T) {
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	limiter := openTestLimiter(t, &now)
	request := validLimitRequest("tenant-a", "crashed-request")
	request.Limits.MaxConcurrentInvocations = 1
	permit, err := limiter.Acquire(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	now = permit.ExpiresAt.Add(time.Millisecond)
	replacement := request
	replacement.RequestID = "replacement-request"
	if _, err := limiter.Acquire(t.Context(), replacement); err != nil {
		t.Fatalf("expired crashed permit still consumed concurrency: %v", err)
	}
}

func TestSQLInvocationLimiterSerializesConcurrentReplicas(t *testing.T) {
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	limiter := openTestLimiter(t, &now)
	const concurrentLimit = 3
	const contenders = 20
	var wait sync.WaitGroup
	results := make(chan error, contenders)
	for index := 0; index < contenders; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			request := validLimitRequest("tenant-a", fmt.Sprintf("request-%02d", index))
			request.Limits.MaxRequestsPerMinute = contenders
			request.Limits.MaxConcurrentInvocations = concurrentLimit
			_, err := limiter.Acquire(context.Background(), request)
			results <- err
		}(index)
	}
	wait.Wait()
	close(results)
	allowed := 0
	limited := 0
	for err := range results {
		switch {
		case err == nil:
			allowed++
		case errors.Is(err, domain.ErrInvocationConcurrency):
			limited++
		default:
			t.Fatalf("unexpected acquire error=%v", err)
		}
	}
	if allowed != concurrentLimit || limited != contenders-concurrentLimit {
		t.Fatalf("allowed=%d limited=%d", allowed, limited)
	}
}

func openTestLimiter(t *testing.T, now *time.Time) *SQLInvocationLimiter {
	t.Helper()
	host, err := databasehost.Open(t.Context(), databasehost.Config{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "gateway.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	coordinator, err := databasehost.NewMigrationCoordinator(host)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyMigrations(t.Context(), coordinator, host.Database(), host.Profile(), host.Renderer()); err != nil {
		t.Fatal(err)
	}
	limiter, err := NewSQLInvocationLimiter(host.Database(), host.Profile(), host.Renderer(), host.Driver())
	if err != nil {
		t.Fatal(err)
	}
	limiter.now = func(context.Context, sqlhost.DBTX) (time.Time, error) {
		return now.UTC(), nil
	}
	return limiter
}

func validLimitRequest(tenantID, requestID string) domain.InvocationLimitRequest {
	return domain.InvocationLimitRequest{
		TenantID: tenantID, RequestID: requestID, RouteKey: "primary", RouteRevision: "route-revision-1",
		Limits: domain.InvocationLimits{
			MaxRequestsPerMinute: 100, MaxConcurrentInvocations: 10, MaxInvocationDurationMillis: int64(time.Minute / time.Millisecond),
		},
	}
}
