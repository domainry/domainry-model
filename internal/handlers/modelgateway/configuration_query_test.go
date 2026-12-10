package modelgateway

import (
	"context"
	"errors"
	"testing"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestConfigurationQueriesDeriveTenantAndRequireExactCapability(t *testing.T) {
	secondConnection := validConfigurationQueryConnection("tenant-a")
	secondConnection.ConnectionKey = "provider-b"
	secondConnection.ConnectionRevision = "connection-2"
	secondPricing := domain.PricingRevisionRecord{
		TenantID: "tenant-a", Pricing: validPricingSnapshot("pricing-2"), Status: "published", Revision: 1,
	}
	secondRoute := validConfigurationQueryRoute("tenant-a")
	secondRoute.RouteKey = "secondary"
	secondRoute.RouteRevision = "route-disabled-2"
	stub := &configurationQueryStub{
		connections: []domain.ProviderConnectionRevision{validConfigurationQueryConnection("tenant-a"), secondConnection},
		pricing: []domain.PricingRevisionRecord{{
			TenantID: "tenant-a", Pricing: validPricingSnapshot("pricing-1"), Status: "retired", Revision: 2,
		}, secondPricing},
		routes: []domain.RouteDefinition{validConfigurationQueryRoute("tenant-a"), secondRoute},
	}
	connections, err := ListConnectionRevisions(
		t.Context(), stub, validManagementPrincipal(domain.CapabilityConnectionManage),
		ConnectionRevisionPageRequest{Limit: 1},
	)
	if err != nil || len(connections.Items) != 1 || connections.Next == nil ||
		connections.Next.ConnectionKey != "provider" || stub.connectionTenant != "tenant-a" || stub.connectionLimit != 2 {
		t.Fatalf("connections=%#v tenant=%q error=%v", connections, stub.connectionTenant, err)
	}
	pricing, err := ListPricingRevisions(
		t.Context(), stub, validManagementPrincipal(domain.CapabilityPricingManage),
		PricingRevisionPageRequest{Limit: 1},
	)
	if err != nil || len(pricing.Items) != 1 || pricing.Next == nil ||
		pricing.Next.PricingRevision != "pricing-1" || stub.pricingTenant != "tenant-a" ||
		pricing.Items[0].Status != "retired" || stub.pricingLimit != 2 {
		t.Fatalf("pricing=%#v tenant=%q error=%v", pricing, stub.pricingTenant, err)
	}
	routes, err := ListRoutes(
		t.Context(), stub, validManagementPrincipal(domain.CapabilityRouteManage), RoutePageRequest{Limit: 1},
	)
	if err != nil || len(routes.Items) != 1 || routes.Next == nil || routes.Next.RouteKey != "primary" ||
		stub.routeTenant != "tenant-a" || stub.routeLimit != 2 {
		t.Fatalf("routes=%#v tenant=%q error=%v", routes, stub.routeTenant, err)
	}

	stub.connectionCalls = 0
	_, err = ListConnectionRevisions(t.Context(), stub, validManagementPrincipal(), ConnectionRevisionPageRequest{})
	if !errors.Is(err, domain.ErrForbidden) || stub.connectionCalls != 0 {
		t.Fatalf("unauthorized query error=%v calls=%d", err, stub.connectionCalls)
	}
}

func TestCatalogQueryRequiresReadCapabilityAndRejectsCrossTenantResults(t *testing.T) {
	stub := &configurationQueryStub{catalog: []domain.CatalogRoute{{
		TenantID: "tenant-a", RouteKey: "primary", RouteRevision: "route-1",
		Protocol: domain.ProtocolOpenAIResponses, Model: "gpt-5", MaxOutputTokens: 4096,
	}}}
	principal := domain.CatalogPrincipal{
		TenantID: "tenant-a", SubjectID: "user-a", AuthorizationRevision: "revision-a",
		Capabilities: map[string]struct{}{domain.CapabilityCatalogRead: {}},
	}
	page, err := ListCatalog(t.Context(), stub, principal, RoutePageRequest{})
	if err != nil || len(page.Items) != 1 || stub.catalogTenant != "tenant-a" {
		t.Fatalf("catalog=%#v tenant=%q error=%v", page, stub.catalogTenant, err)
	}

	principal.Capabilities = nil
	if _, err := ListCatalog(t.Context(), stub, principal, RoutePageRequest{}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("missing catalog capability error=%v", err)
	}
	principal.Capabilities = map[string]struct{}{domain.CapabilityCatalogRead: {}}
	stub.catalog[0].TenantID = "tenant-b"
	if _, err := ListCatalog(t.Context(), stub, principal, RoutePageRequest{}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("cross-tenant catalog error=%v", err)
	}
}

func TestConfigurationQueriesRejectInvalidPageBeforeCapability(t *testing.T) {
	stub := &configurationQueryStub{}
	principal := validManagementPrincipal(domain.CapabilityConnectionManage)
	_, err := ListConnectionRevisions(
		t.Context(), stub, principal,
		ConnectionRevisionPageRequest{
			After: &ConnectionRevisionCursor{ConnectionKey: "provider", ConnectionRevision: "../foreign"},
		},
	)
	if !errors.Is(err, domain.ErrConfigurationInvalid) || stub.connectionCalls != 0 {
		t.Fatalf("invalid cursor error=%v calls=%d", err, stub.connectionCalls)
	}
	_, err = ListConnectionRevisions(
		t.Context(), stub, principal, ConnectionRevisionPageRequest{Limit: MaximumConfigurationPageSize + 1},
	)
	if !errors.Is(err, domain.ErrConfigurationInvalid) || stub.connectionCalls != 0 {
		t.Fatalf("invalid limit error=%v calls=%d", err, stub.connectionCalls)
	}
}

func TestConfigurationQueriesRejectCrossTenantBindingResults(t *testing.T) {
	stub := &configurationQueryStub{
		connections: []domain.ProviderConnectionRevision{validConfigurationQueryConnection("tenant-b")},
		pricing: []domain.PricingRevisionRecord{{
			TenantID: "tenant-b", Pricing: validPricingSnapshot("pricing-1"), Status: "published", Revision: 1,
		}},
		routes: []domain.RouteDefinition{validConfigurationQueryRoute("tenant-b")},
	}
	if _, err := ListConnectionRevisions(
		t.Context(), stub, validManagementPrincipal(domain.CapabilityConnectionManage),
		ConnectionRevisionPageRequest{},
	); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("cross-tenant connection error=%v", err)
	}
	if _, err := ListPricingRevisions(
		t.Context(), stub, validManagementPrincipal(domain.CapabilityPricingManage),
		PricingRevisionPageRequest{},
	); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("cross-tenant pricing error=%v", err)
	}
	if _, err := ListRoutes(
		t.Context(), stub, validManagementPrincipal(domain.CapabilityRouteManage),
		RoutePageRequest{},
	); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("cross-tenant route error=%v", err)
	}
}

type configurationQueryStub struct {
	catalog          []domain.CatalogRoute
	catalogTenant    string
	connections      []domain.ProviderConnectionRevision
	pricing          []domain.PricingRevisionRecord
	routes           []domain.RouteDefinition
	connectionTenant string
	pricingTenant    string
	routeTenant      string
	connectionCalls  int
	connectionLimit  int
	pricingLimit     int
	routeLimit       int
	connectionAfter  ConnectionRevisionCursor
	pricingAfter     PricingRevisionCursor
	routeAfter       RouteCursor
}

func (stub *configurationQueryStub) ListPublishedCatalogRoutes(
	_ context.Context,
	tenantID string,
	_ RouteCursor,
	_ int,
) ([]domain.CatalogRoute, error) {
	stub.catalogTenant = tenantID
	return stub.catalog, nil
}

func (stub *configurationQueryStub) ListConnectionRevisions(
	_ context.Context,
	tenantID string,
	after ConnectionRevisionCursor,
	limit int,
) ([]domain.ProviderConnectionRevision, error) {
	stub.connectionCalls++
	stub.connectionTenant = tenantID
	stub.connectionAfter = after
	stub.connectionLimit = limit
	return stub.connections, nil
}

func (stub *configurationQueryStub) ListPricingRevisions(
	_ context.Context,
	tenantID string,
	after PricingRevisionCursor,
	limit int,
) ([]domain.PricingRevisionRecord, error) {
	stub.pricingTenant = tenantID
	stub.pricingAfter = after
	stub.pricingLimit = limit
	return stub.pricing, nil
}

func (stub *configurationQueryStub) ListRoutes(
	_ context.Context,
	tenantID string,
	after RouteCursor,
	limit int,
) ([]domain.RouteDefinition, error) {
	stub.routeTenant = tenantID
	stub.routeAfter = after
	stub.routeLimit = limit
	return stub.routes, nil
}

func validConfigurationQueryConnection(tenantID string) domain.ProviderConnectionRevision {
	return domain.ProviderConnectionRevision{
		TenantID: tenantID, ConnectionKey: "provider", ConnectionRevision: "connection-1", Provider: "openai",
		Upstream: "https://api.openai.com", CredentialSecretID: "secret-a", CredentialGrantID: "grant-a",
		CredentialPurpose: "native_model_provider", AuthScheme: "bearer", Status: "active", Revision: 1,
	}
}

func validConfigurationQueryRoute(tenantID string) domain.RouteDefinition {
	return domain.RouteDefinition{
		TenantID: tenantID, RouteKey: "primary", RouteRevision: "route-disabled-1", ConnectionKey: "provider",
		ConnectionRevision: "connection-1", PricingRevision: "pricing-1", Protocol: domain.ProtocolOpenAIResponses,
		UpstreamModel: "gpt-5", MaxRequestBytes: 1024, MaxOutputTokens: 128, MaxRequestsPerMinute: 60,
		MaxConcurrentInvocations: 10, MaxInvocationDurationMillis: 60_000, Status: "disabled", Revision: 2,
	}
}
