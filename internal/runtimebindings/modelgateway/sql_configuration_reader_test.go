package modelgateway

import (
	"reflect"
	"strings"
	"testing"

	ormdialect "github.com/domainry/domainry-orm/dialect"
	"github.com/domainry/domainry-orm/query"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
)

func TestSQLConfigurationReaderListsOnlyRequestedTenant(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	tenantA := validRouteFixture("tenant-a")
	tenantASecond := validRouteFixture("tenant-a")
	tenantASecond.routeKey = "secondary"
	tenantASecond.routeRevision = "route-tenant-a-secondary"
	tenantASecond.connectionKey = "provider-secondary"
	tenantASecond.connectionRevision = "connection-tenant-a-secondary"
	tenantASecond.pricingRevision = "pricing-tenant-a-secondary"
	tenantASecond.secretID = "secret-tenant-a-secondary"
	tenantASecond.grantID = "grant-tenant-a-secondary"
	tenantASecond.routeStatus = modelRouteDisabled
	tenantAConnectionRevision := tenantA
	tenantAConnectionRevision.connectionRevision = "connection-tenant-a-z"
	tenantAConnectionRevision.secretID = "secret-tenant-a-z"
	tenantAConnectionRevision.grantID = "grant-tenant-a-z"
	tenantB := validRouteFixture("tenant-b")
	seedRouteFixture(t, host, tenantA)
	seedConnection(t, host, tenantAConnectionRevision)
	seedRouteFixture(t, host, tenantASecond)
	seedRouteFixture(t, host, tenantB)
	reader, err := NewSQLConfigurationReader(host.Database(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	connections, err := reader.ListConnectionRevisions(
		t.Context(), "tenant-a", handlers.ConnectionRevisionCursor{}, 10,
	)
	if err != nil || len(connections) != 3 || connections[0].TenantID != "tenant-a" ||
		connections[0].CredentialSecretID != tenantA.secretID ||
		connections[1].CredentialSecretID != tenantAConnectionRevision.secretID ||
		connections[2].CredentialSecretID != tenantASecond.secretID {
		t.Fatalf("connections=%#v error=%v", connections, err)
	}
	connectionTail, err := reader.ListConnectionRevisions(
		t.Context(), "tenant-a", handlers.ConnectionRevisionCursor{
			ConnectionKey: connections[0].ConnectionKey, ConnectionRevision: connections[0].ConnectionRevision,
		}, 10,
	)
	if err != nil || len(connectionTail) != 2 ||
		connectionTail[0].ConnectionRevision != tenantAConnectionRevision.connectionRevision ||
		connectionTail[1].ConnectionKey != tenantASecond.connectionKey {
		t.Fatalf("connection tail=%#v error=%v", connectionTail, err)
	}
	connectionFinal, err := reader.ListConnectionRevisions(
		t.Context(), "tenant-a", handlers.ConnectionRevisionCursor{
			ConnectionKey: connectionTail[0].ConnectionKey, ConnectionRevision: connectionTail[0].ConnectionRevision,
		}, 10,
	)
	if err != nil || len(connectionFinal) != 1 || connectionFinal[0].ConnectionKey != tenantASecond.connectionKey {
		t.Fatalf("connection final=%#v error=%v", connectionFinal, err)
	}
	pricing, err := reader.ListPricingRevisions(t.Context(), "tenant-a", handlers.PricingRevisionCursor{}, 10)
	if err != nil || len(pricing) != 2 || pricing[0].TenantID != "tenant-a" ||
		pricing[0].Pricing.PricingRevision != tenantA.pricingRevision ||
		pricing[1].Pricing.PricingRevision != tenantASecond.pricingRevision {
		t.Fatalf("pricing=%#v error=%v", pricing, err)
	}
	pricingTail, err := reader.ListPricingRevisions(
		t.Context(), "tenant-a", handlers.PricingRevisionCursor{PricingRevision: pricing[0].Pricing.PricingRevision}, 10,
	)
	if err != nil || len(pricingTail) != 1 || pricingTail[0].Pricing.PricingRevision != tenantASecond.pricingRevision {
		t.Fatalf("pricing tail=%#v error=%v", pricingTail, err)
	}
	routes, err := reader.ListRoutes(t.Context(), "tenant-a", handlers.RouteCursor{}, 10)
	if err != nil || len(routes) != 2 || routes[0].TenantID != "tenant-a" ||
		routes[0].ConnectionRevision != tenantA.connectionRevision || routes[1].RouteKey != tenantASecond.routeKey {
		t.Fatalf("routes=%#v error=%v", routes, err)
	}
	routeTail, err := reader.ListRoutes(
		t.Context(), "tenant-a", handlers.RouteCursor{RouteKey: routes[0].RouteKey}, 10,
	)
	if err != nil || len(routeTail) != 1 || routeTail[0].RouteKey != tenantASecond.routeKey {
		t.Fatalf("route tail=%#v error=%v", routeTail, err)
	}
	catalog, err := reader.ListPublishedCatalogRoutes(t.Context(), "tenant-a", handlers.RouteCursor{}, 10)
	if err != nil || len(catalog) != 1 || catalog[0].TenantID != "tenant-a" ||
		catalog[0].RouteKey != tenantA.routeKey || catalog[0].Model != tenantA.model {
		t.Fatalf("catalog=%#v error=%v", catalog, err)
	}
}

func TestConfigurationListQueriesHavePortableBoundTenantPredicate(t *testing.T) {
	fixtures := []struct {
		name        string
		dialect     string
		placeholder string
	}{
		{name: "sqlite", dialect: "sqlite", placeholder: "?"},
		{name: "postgres", dialect: "postgres", placeholder: "$1"},
		{name: "mysql", dialect: "mysql", placeholder: "?"},
	}
	queries := []struct {
		name         string
		cursorColumn string
		build        func(renderer query.Renderer) (string, []any, error)
		arguments    []any
	}{
		{
			name: "connections", cursorColumn: "connection_key",
			build: func(renderer query.Renderer) (string, []any, error) {
				return buildConnectionRevisionListQuery(renderer, "tenant-a", handlers.ConnectionRevisionCursor{
					ConnectionKey: "provider", ConnectionRevision: "connection-1",
				}, 2)
			},
			arguments: []any{"tenant-a", "provider", "provider", "connection-1", 2},
		},
		{
			name: "pricing", cursorColumn: "pricing_revision",
			build: func(renderer query.Renderer) (string, []any, error) {
				return buildPricingRevisionListQuery(
					renderer, "tenant-a", handlers.PricingRevisionCursor{PricingRevision: "pricing-1"}, 2,
				)
			},
			arguments: []any{"tenant-a", "pricing-1", 2},
		},
		{
			name: "routes", cursorColumn: "route_key",
			build: func(renderer query.Renderer) (string, []any, error) {
				return buildRouteListQuery(renderer, "tenant-a", handlers.RouteCursor{RouteKey: "primary"}, 2)
			},
			arguments: []any{"tenant-a", "primary", 2},
		},
		{
			name: "catalog", cursorColumn: "route_key",
			build: func(renderer query.Renderer) (string, []any, error) {
				return buildPublishedCatalogListQuery(renderer, "tenant-a", handlers.RouteCursor{RouteKey: "primary"}, 2)
			},
			arguments: []any{"tenant-a", "published", "primary", 2},
		},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			renderer, err := ormdialect.ParseRenderer(fixture.dialect, "", "")
			if err != nil {
				t.Fatal(err)
			}
			for _, queryCase := range queries {
				t.Run(queryCase.name, func(t *testing.T) {
					statement, arguments, err := queryCase.build(renderer)
					if err != nil {
						t.Fatal(err)
					}
					normalized := strings.NewReplacer("`", "", "\"", "").Replace(statement)
					if !strings.Contains(normalized, "tenant_id = "+fixture.placeholder) ||
						!strings.Contains(normalized, queryCase.cursorColumn+" >") ||
						strings.Contains(statement, "tenant-a") || !reflect.DeepEqual(arguments, queryCase.arguments) {
						t.Fatalf("query=%s arguments=%#v", statement, arguments)
					}
				})
			}
		})
	}
}
