package modelgateway

import (
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	ormdialect "github.com/domainry/domainry-orm/dialect"
	"github.com/domainry/domainry-orm/query"
	"github.com/domainry/praxis-llm-gateway/internal/composition/databasehost"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestSQLRouteResolverScopesSameRouteKeyAndSecretReferencesByTenant(t *testing.T) {
	host, resolver := openTestRouteResolver(t)
	tenantA := validRouteFixture("tenant-a")
	tenantB := validRouteFixture("tenant-b")
	tenantB.provider = "anthropic"
	tenantB.origin = "https://api.anthropic.com"
	tenantB.secretID = "secret-b"
	tenantB.grantID = "grant-b"
	tenantB.model = "claude-sonnet-4-5"
	seedRouteFixture(t, host, tenantA)
	seedRouteFixture(t, host, tenantB)

	decisionA, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "primary", "route-tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	decisionB, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-b"), "primary", "route-tenant-b")
	if err != nil {
		t.Fatal(err)
	}
	if decisionA.TenantID != "tenant-a" || decisionA.CredentialSecretID != "secret-tenant-a" ||
		decisionA.CredentialGrantID != "grant-tenant-a" || decisionA.Provider != "openai" {
		t.Fatalf("tenant-a decision=%#v", decisionA)
	}
	if decisionB.TenantID != "tenant-b" || decisionB.CredentialSecretID != "secret-b" ||
		decisionB.CredentialGrantID != "grant-b" || decisionB.Provider != "anthropic" {
		t.Fatalf("tenant-b decision=%#v", decisionB)
	}
	if decisionA.Pricing.PricingRevision != "pricing-tenant-a" || decisionB.Pricing.PricingRevision != "pricing-tenant-b" ||
		decisionA.AllowedMethods[0] != "POST" || decisionA.AllowedPathPrefixes[0] != "/v1/responses" {
		t.Fatalf("resolved decisions lack frozen route facts: a=%#v b=%#v", decisionA, decisionB)
	}
}

func TestSQLRouteResolverNeverFallsBackAcrossTenants(t *testing.T) {
	host, resolver := openTestRouteResolver(t)
	seedRouteFixture(t, host, validRouteFixture("tenant-a"))
	_, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-b"), "primary", "route-tenant-a")
	if !errors.Is(err, domain.ErrRouteUnavailable) {
		t.Fatalf("cross-tenant resolve error=%v", err)
	}
}

func TestSQLRouteResolverRequiresSameTenantConnectionAndPricing(t *testing.T) {
	host, resolver := openTestRouteResolver(t)
	foreign := validRouteFixture("tenant-b")
	seedConnection(t, host, foreign)
	seedPricing(t, host, foreign)
	route := validRouteFixture("tenant-a")
	route.connectionKey = foreign.connectionKey
	route.connectionRevision = foreign.connectionRevision
	route.pricingRevision = foreign.pricingRevision
	seedRoute(t, host, route)
	_, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), route.routeKey, route.routeRevision)
	if !errors.Is(err, domain.ErrRouteUnavailable) {
		t.Fatalf("mixed-tenant configuration error=%v", err)
	}
}

func TestSQLRouteResolverRejectsUnpublishedDependencies(t *testing.T) {
	fixtures := []struct {
		name   string
		mutate func(*routeFixture)
	}{
		{name: "route", mutate: func(value *routeFixture) { value.routeStatus = "draft" }},
		{name: "connection", mutate: func(value *routeFixture) { value.connectionStatus = "revoked" }},
		{name: "pricing", mutate: func(value *routeFixture) { value.pricingStatus = "draft" }},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			host, resolver := openTestRouteResolver(t)
			configuration := validRouteFixture("tenant-a")
			fixture.mutate(&configuration)
			seedRouteFixture(t, host, configuration)
			_, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), configuration.routeKey, configuration.routeRevision)
			if !errors.Is(err, domain.ErrRouteUnavailable) {
				t.Fatalf("unpublished %s error=%v", fixture.name, err)
			}
		})
	}
}

func TestSQLRouteResolverFailsClosedOnInvalidStoredConfiguration(t *testing.T) {
	fixtures := []struct {
		name   string
		mutate func(*routeFixture)
	}{
		{name: "protocol", mutate: func(value *routeFixture) { value.protocol = "openai_compatible" }},
		{name: "private upstream", mutate: func(value *routeFixture) { value.origin = "https://169.254.169.254" }},
		{name: "credential purpose", mutate: func(value *routeFixture) { value.purpose = "general_secret" }},
		{name: "request limit", mutate: func(value *routeFixture) { value.maxRequestBytes = domain.MaximumRequestBytes + 1 }},
		{name: "output limit", mutate: func(value *routeFixture) { value.maxOutputTokens = 0 }},
		{name: "pricing", mutate: func(value *routeFixture) { value.outputCredits = -1 }},
		{name: "reserved custom header", mutate: func(value *routeFixture) { value.authScheme = "custom_header"; value.authHeaderName = "Authorization" }},
		{name: "oversized custom header", mutate: func(value *routeFixture) {
			value.authScheme = "custom_header"
			value.authHeaderName = strings.Repeat("x", 201)
		}},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			host, resolver := openTestRouteResolver(t)
			configuration := validRouteFixture("tenant-a")
			fixture.mutate(&configuration)
			seedRouteFixture(t, host, configuration)
			_, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), configuration.routeKey, configuration.routeRevision)
			if !errors.Is(err, domain.ErrRouteUnavailable) {
				t.Fatalf("invalid stored %s error=%v", fixture.name, err)
			}
		})
	}
}

func TestSQLRouteResolverRejectsUntrustedPrincipalBeforeDatabaseAccess(t *testing.T) {
	host, resolver := openTestRouteResolver(t)
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}
	principal := validRoutePrincipal("tenant-a")
	delete(principal.Capabilities, domain.CapabilityInvoke)
	_, err := resolver.Resolve(t.Context(), principal, "primary", "route-tenant-a")
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("untrusted principal error=%v", err)
	}
	_, err = resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "../foreign-route", "route-tenant-a")
	if !errors.Is(err, domain.ErrRouteUnavailable) {
		t.Fatalf("unsafe route key error=%v", err)
	}
}

func TestProviderConnectionSchemaStoresOnlyCredentialReferences(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	rows, err := host.Database().QueryContext(t.Context(), `PRAGMA table_info("model_provider_connection_revisions")`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns := map[string]bool{}
	for rows.Next() {
		var sequence int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&sequence, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"tenant_id", "credential_secret_id", "credential_grant_id", "credential_purpose"} {
		if !columns[required] {
			t.Fatalf("connection schema missing %q: %#v", required, columns)
		}
	}
	for _, forbidden := range []string{"credential_value", "secret_value", "provider_token", "api_key", "plaintext", "ciphertext"} {
		if columns[forbidden] {
			t.Fatalf("connection schema persists forbidden credential material in %q", forbidden)
		}
	}
}

func TestModelAuditSchemaCannotPersistSensitivePayloads(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	rows, err := host.Database().QueryContext(t.Context(), `PRAGMA table_info("model_audit_events")`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns := map[string]bool{}
	for rows.Next() {
		var sequence int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&sequence, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"tenant_id", "principal_type", "user_id", "runtime_id", "authorization_revision",
		"route_key", "connection_key", "pricing_revision", "secret_id", "grant_id", "purpose", "result",
	} {
		if !columns[required] {
			t.Fatalf("audit schema missing %q", required)
		}
	}
	for name := range columns {
		lower := strings.ToLower(name)
		for _, forbidden := range []string{
			"token", "credential", "value", "plaintext", "ciphertext", "prompt", "output", "request_body", "response_body",
		} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("audit schema column %q can persist sensitive payload", name)
			}
		}
	}
}

func TestRouteResolutionQueryHasPortableTenantPredicatesAndBoundValues(t *testing.T) {
	fixtures := []struct {
		name        string
		dialect     string
		placeholder string
	}{
		{name: "sqlite", dialect: "sqlite", placeholder: "?"},
		{name: "postgres", dialect: "postgres", placeholder: "$1"},
		{name: "mysql", dialect: "mysql", placeholder: "?"},
	}
	wantArguments := []any{"tenant-a", "primary", "route-tenant-a", modelRoutePublished, providerConnectionActive, pricingRevisionPublished}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			renderer, err := ormdialect.ParseRenderer(fixture.dialect, "", "")
			if err != nil {
				t.Fatal(err)
			}
			statement, arguments, err := buildRouteResolutionQuery(renderer, "tenant-a", "primary", "route-tenant-a")
			if err != nil {
				t.Fatal(err)
			}
			normalized := strings.NewReplacer("`", "", "\"", "").Replace(statement)
			for _, predicate := range []string{
				"c.tenant_id = r.tenant_id",
				"p.tenant_id = r.tenant_id",
				"r.tenant_id = " + fixture.placeholder,
				"c.connection_revision = r.connection_revision",
				"p.pricing_revision = r.pricing_revision",
			} {
				if !strings.Contains(normalized, predicate) {
					t.Fatalf("query missing %q: %s", predicate, statement)
				}
			}
			if strings.Contains(statement, "tenant-a") || strings.Contains(statement, "primary") || !reflect.DeepEqual(arguments, wantArguments) {
				t.Fatalf("query=%s arguments=%#v", statement, arguments)
			}
		})
	}
}

type routeFixture struct {
	tenantID                    string
	routeKey                    string
	routeRevision               string
	connectionKey               string
	connectionRevision          string
	pricingRevision             string
	provider                    string
	origin                      string
	secretID                    string
	grantID                     string
	purpose                     string
	authScheme                  string
	authHeaderName              string
	connectionStatus            string
	pricingStatus               string
	routeStatus                 string
	protocol                    string
	model                       string
	maxRequestBytes             int64
	maxOutputTokens             int64
	maxRequestsPerMinute        int64
	maxConcurrentInvocations    int64
	maxInvocationDurationMillis int64
	outputCredits               int64
}

func validRouteFixture(tenantID string) routeFixture {
	return routeFixture{
		tenantID: tenantID, routeKey: "primary", routeRevision: "route-" + tenantID,
		connectionKey: "provider", connectionRevision: "connection-" + tenantID,
		pricingRevision: "pricing-" + tenantID, provider: "openai", origin: "https://api.openai.com",
		secretID: "secret-" + tenantID, grantID: "grant-" + tenantID, purpose: "native_model_provider",
		authScheme: "bearer", connectionStatus: providerConnectionActive, pricingStatus: pricingRevisionPublished,
		routeStatus: modelRoutePublished, protocol: string(domain.ProtocolOpenAIResponses), model: "gpt-5",
		maxRequestBytes: 1024 * 1024, maxOutputTokens: 4096, maxRequestsPerMinute: 60,
		maxConcurrentInvocations: 10, maxInvocationDurationMillis: 60_000, outputCredits: 2_000_000,
	}
}

func validRoutePrincipal(tenantID string) domain.RuntimePrincipal {
	return domain.RuntimePrincipal{
		Type: domain.PrincipalRuntime, TenantID: tenantID, UserID: "user-a", RuntimeID: "runtime-a",
		AuthorizationRevision: "authorization-a", Capabilities: map[string]struct{}{domain.CapabilityInvoke: {}},
	}
}

func openTestRouteResolver(t *testing.T) (*databasehost.Host, *SQLRouteResolver) {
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
	resolver, err := NewSQLRouteResolver(host.Database(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	return host, resolver
}

func seedRouteFixture(t *testing.T, host *databasehost.Host, value routeFixture) {
	t.Helper()
	seedConnection(t, host, value)
	seedPricing(t, host, value)
	seedRoute(t, host, value)
}

func seedConnection(t *testing.T, host *databasehost.Host, value routeFixture) {
	t.Helper()
	builder := query.NewInsertBuilder(host.Renderer(), modelProviderConnectionTable).
		Columns(
			"tenant_id", "connection_key", "connection_revision", "provider", "upstream_origin",
			"credential_secret_id", "credential_grant_id", "credential_purpose", "auth_scheme",
			"auth_header_name", "status", "created_at_ms",
		).
		Values(
			value.tenantID, value.connectionKey, value.connectionRevision, value.provider, value.origin,
			value.secretID, value.grantID, value.purpose, value.authScheme, value.authHeaderName,
			value.connectionStatus, int64(1),
		)
	execRouteBuilder(t, host, builder)
}

func seedPricing(t *testing.T, host *databasehost.Host, value routeFixture) {
	t.Helper()
	builder := query.NewInsertBuilder(host.Renderer(), modelPricingRevisionTable).
		Columns(
			"tenant_id", "pricing_revision", "currency", "input_provider_micros_per_million",
			"output_provider_micros_per_million", "cache_read_provider_micros_per_million",
			"cache_write_provider_micros_per_million", "input_credit_units_per_million",
			"output_credit_units_per_million", "cache_read_credit_units_per_million",
			"cache_write_credit_units_per_million", "status", "created_at_ms",
		).
		Values(
			value.tenantID, value.pricingRevision, "USD", int64(1_000_000), int64(2_000_000),
			int64(100_000), int64(200_000), int64(1_000_000), value.outputCredits,
			int64(100_000), int64(200_000), value.pricingStatus, int64(1),
		)
	execRouteBuilder(t, host, builder)
}

func seedRoute(t *testing.T, host *databasehost.Host, value routeFixture) {
	t.Helper()
	builder := query.NewInsertBuilder(host.Renderer(), modelRouteTable).
		Columns(
			"tenant_id", "route_key", "route_revision", "connection_key", "connection_revision",
			"pricing_revision", "protocol", "upstream_model", "max_request_bytes", "max_output_tokens",
			"max_requests_per_minute", "max_concurrent_invocations", "max_invocation_duration_ms",
			"status", "updated_at_ms",
		).
		Values(
			value.tenantID, value.routeKey, value.routeRevision, value.connectionKey, value.connectionRevision,
			value.pricingRevision, value.protocol, value.model, value.maxRequestBytes, value.maxOutputTokens,
			value.maxRequestsPerMinute, value.maxConcurrentInvocations, value.maxInvocationDurationMillis,
			value.routeStatus, int64(1),
		)
	execRouteBuilder(t, host, builder)
}

type routeInsertBuilder interface {
	Build() (string, []any, error)
}

func execRouteBuilder(t *testing.T, host *databasehost.Host, builder routeInsertBuilder) {
	t.Helper()
	statement, arguments, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.Database().ExecContext(t.Context(), statement, arguments...); err != nil {
		t.Fatal(err)
	}
}
