package modelgateway

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	ormdialect "github.com/domainry/domainry-orm/dialect"
	"github.com/domainry/domainry-orm/sqlhost"
	"github.com/domainry/praxis-llm-gateway/internal/composition/databasehost"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestSQLManagementRateLimiterScopesByTenantUserAndEndpoint(t *testing.T) {
	now := time.Date(2026, time.December, 8, 0, 0, 10, 0, time.UTC)
	_, limiter := openTestManagementRateLimiter(t, &now)
	request := validManagementRateLimitRequest("tenant-a", "user-a", "route.publish")
	request.MaximumRequests = 2
	for attempt := 0; attempt < 2; attempt++ {
		decision, err := limiter.AllowManagementRequest(t.Context(), request)
		if err != nil || !decision.Allowed {
			t.Fatalf("allowed attempt %d decision=%#v error=%v", attempt, decision, err)
		}
	}
	decision, err := limiter.AllowManagementRequest(t.Context(), request)
	if err != nil || decision.Allowed || decision.RetryAfter != 50*time.Second {
		t.Fatalf("limited decision=%#v error=%v", decision, err)
	}
	for _, independent := range []domain.ManagementRateLimitRequest{
		validManagementRateLimitRequest("tenant-b", "user-a", "route.publish"),
		validManagementRateLimitRequest("tenant-a", "user-b", "route.publish"),
		validManagementRateLimitRequest("tenant-a", "user-a", "route.disable"),
	} {
		independent.MaximumRequests = 1
		if decision, err := limiter.AllowManagementRequest(t.Context(), independent); err != nil || !decision.Allowed {
			t.Fatalf("independent scope %#v decision=%#v error=%v", independent, decision, err)
		}
	}
	now = now.Add(50 * time.Second)
	if decision, err := limiter.AllowManagementRequest(t.Context(), request); err != nil || !decision.Allowed {
		t.Fatalf("new window decision=%#v error=%v", decision, err)
	}
}

func TestSQLManagementRateLimiterSerializesConcurrentReplicas(t *testing.T) {
	now := time.Date(2026, time.December, 8, 0, 0, 10, 0, time.UTC)
	_, limiter := openTestManagementRateLimiter(t, &now)
	const maximum = 3
	const contenders = 20
	results := make(chan struct {
		decision domain.ManagementRateLimitDecision
		err      error
	}, contenders)
	var wait sync.WaitGroup
	for index := 0; index < contenders; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			request := validManagementRateLimitRequest("tenant-a", "user-a", "route.publish")
			request.MaximumRequests = maximum
			decision, err := limiter.AllowManagementRequest(context.Background(), request)
			results <- struct {
				decision domain.ManagementRateLimitDecision
				err      error
			}{decision: decision, err: err}
		}(index)
	}
	wait.Wait()
	close(results)
	allowed, limited := 0, 0
	for result := range results {
		if result.err != nil {
			t.Fatalf("concurrent rate limit error=%v", result.err)
		}
		if result.decision.Allowed {
			allowed++
		} else {
			limited++
		}
	}
	if allowed != maximum || limited != contenders-maximum {
		t.Fatalf("allowed=%d limited=%d", allowed, limited)
	}
}

func TestSQLManagementRateLimitSchemaContainsNoRequestPayload(t *testing.T) {
	host, _ := openTestManagementRateLimiter(t, new(time.Time))
	rows, err := host.Database().QueryContext(t.Context(), "PRAGMA table_info(model_management_rate_limit_buckets)")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns := map[string]bool{}
	for rows.Next() {
		var ordinal, notNull, primaryKey int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&ordinal, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		columns[name] = true
		for _, forbidden := range []string{"token", "secret", "credential", "body", "origin", "cookie", "ip", "email"} {
			if strings.Contains(strings.ToLower(name), forbidden) {
				t.Fatalf("management rate limit schema contains forbidden column %q", name)
			}
		}
	}
	for _, required := range []string{"tenant_id", "user_id", "endpoint_policy", "window_started_at_ms", "request_count", "revision"} {
		if !columns[required] {
			t.Fatalf("missing management rate limit column %q: %v", required, columns)
		}
	}
}

func TestManagementRateLimitQueriesBindCompleteScopeAcrossDialects(t *testing.T) {
	request := validManagementRateLimitRequest("tenant-a", "user-a", "route.publish")
	now := time.Date(2026, time.December, 8, 0, 0, 10, 0, time.UTC)
	for _, fixture := range []struct {
		name        string
		dialect     string
		placeholder string
	}{
		{name: "sqlite", dialect: "sqlite", placeholder: "?"},
		{name: "postgres", dialect: "postgres", placeholder: "$1"},
		{name: "mysql", dialect: "mysql", placeholder: "?"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			renderer, err := ormdialect.ParseRenderer(fixture.dialect, "", "")
			if err != nil {
				t.Fatal(err)
			}
			selectStatement, selectArguments, err := buildManagementRateLimitBucketSelect(renderer, request)
			if err != nil {
				t.Fatal(err)
			}
			normalizedSelect := strings.NewReplacer("`", "", "\"", "").Replace(selectStatement)
			for _, predicate := range []string{"tenant_id = ", "user_id = ", "endpoint_policy = "} {
				if !strings.Contains(normalizedSelect, predicate) {
					t.Fatalf("select missing %q: %s", predicate, selectStatement)
				}
			}
			if !strings.Contains(normalizedSelect, "tenant_id = "+fixture.placeholder) ||
				strings.Contains(selectStatement, request.TenantID) || strings.Contains(selectStatement, request.UserID) ||
				strings.Contains(selectStatement, request.EndpointPolicy) ||
				!reflect.DeepEqual(selectArguments, []any{request.TenantID, request.UserID, request.EndpointPolicy}) {
				t.Fatalf("select=%s arguments=%#v", selectStatement, selectArguments)
			}
			updateStatement, updateArguments, err := buildManagementRateLimitBucketAdvance(renderer, request, 7, now.Truncate(time.Minute), 8, now)
			if err != nil {
				t.Fatal(err)
			}
			normalizedUpdate := strings.NewReplacer("`", "", "\"", "").Replace(updateStatement)
			for _, predicate := range []string{"tenant_id = ", "user_id = ", "endpoint_policy = ", "revision = "} {
				if !strings.Contains(normalizedUpdate, predicate) {
					t.Fatalf("update missing %q: %s", predicate, updateStatement)
				}
			}
			for _, value := range []string{request.TenantID, request.UserID, request.EndpointPolicy} {
				if strings.Contains(updateStatement, value) {
					t.Fatalf("update embeds scope value %q: %s", value, updateStatement)
				}
			}
			wantUpdateArguments := []any{now.Truncate(time.Minute).UnixMilli(), int64(8), int64(8), now.UnixMilli(), request.TenantID, request.UserID, request.EndpointPolicy, int64(7)}
			if !reflect.DeepEqual(updateArguments, wantUpdateArguments) {
				t.Fatalf("update=%s arguments=%#v", updateStatement, updateArguments)
			}
		})
	}
}

func openTestManagementRateLimiter(t *testing.T, now *time.Time) (*databasehost.Host, *SQLManagementRateLimiter) {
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
	limiter, err := NewSQLManagementRateLimiter(host.Database(), host.Profile(), host.Renderer(), host.Driver())
	if err != nil {
		t.Fatal(err)
	}
	if !now.IsZero() {
		limiter.now = func(context.Context, sqlhost.DBTX) (time.Time, error) { return now.UTC(), nil }
	}
	return host, limiter
}

func validManagementRateLimitRequest(tenantID, userID, endpoint string) domain.ManagementRateLimitRequest {
	return domain.ManagementRateLimitRequest{
		TenantID: tenantID, UserID: userID, EndpointPolicy: endpoint,
		Scope: domain.ManagementRateLimitScopeTenantUserEndpoint, MaximumRequests: 100, WindowSeconds: 60,
	}
}
