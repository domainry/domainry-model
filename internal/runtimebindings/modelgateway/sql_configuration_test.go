package modelgateway

import (
	"errors"
	"sync"
	"testing"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
)

func TestSQLConfigurationWriterPublishesResolvesAndCASUpdatesRoute(t *testing.T) {
	host, resolver := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	clock := configurationClock{now: configurationWriterTestTime()}
	connectionPrincipal := configurationPrincipal("tenant-a", domain.CapabilityConnectionManage)
	connection, replayed, err := handlers.PublishConnection(
		t.Context(), writer, clock, connectionPrincipal, validConnectionCommand(),
	)
	if err != nil || replayed {
		t.Fatalf("connection=%#v replayed=%v error=%v", connection, replayed, err)
	}
	_, replayed, err = handlers.PublishConnection(t.Context(), writer, clock, connectionPrincipal, validConnectionCommand())
	if err != nil || !replayed {
		t.Fatalf("connection replayed=%v error=%v", replayed, err)
	}
	pricingPrincipal := configurationPrincipal("tenant-a", domain.CapabilityPricingManage)
	pricingCommand := handlers.PublishPricingCommand{MutationID: "mutation-pricing-1", Pricing: configurationPricing("pricing-1")}
	_, replayed, err = handlers.PublishPricing(t.Context(), writer, clock, pricingPrincipal, pricingCommand)
	if err != nil || replayed {
		t.Fatalf("pricing replayed=%v error=%v", replayed, err)
	}
	_, replayed, err = handlers.PublishPricing(t.Context(), writer, clock, pricingPrincipal, pricingCommand)
	if err != nil || !replayed {
		t.Fatalf("pricing replayed=%v error=%v", replayed, err)
	}
	routePrincipal := configurationPrincipal("tenant-a", domain.CapabilityRouteManage)
	routeCommand := configurationRouteCommand("route-1", 0)
	_, replayed, err = handlers.PublishRoute(t.Context(), writer, clock, routePrincipal, routeCommand)
	if err != nil || replayed {
		t.Fatalf("route replayed=%v error=%v", replayed, err)
	}
	decision, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "primary", "route-1")
	if err != nil || decision.RouteRevision != "route-1" || decision.ConnectionRevision != "connection-1" ||
		decision.Pricing.PricingRevision != "pricing-1" || decision.CredentialSecretID != "secret-a" {
		t.Fatalf("decision=%#v error=%v", decision, err)
	}

	updated := configurationRouteCommand("route-2", 1)
	updated.MaxOutputTokens = 8192
	_, replayed, err = handlers.PublishRoute(t.Context(), writer, clock, routePrincipal, updated)
	if err != nil || replayed {
		t.Fatalf("route update replayed=%v error=%v", replayed, err)
	}
	_, replayed, err = handlers.PublishRoute(t.Context(), writer, clock, routePrincipal, updated)
	if err != nil || !replayed {
		t.Fatalf("route update replay replayed=%v error=%v", replayed, err)
	}
	decision, err = resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "primary", "route-2")
	if err != nil || decision.RouteRevision != "route-2" || decision.MaxOutputTokens != 8192 {
		t.Fatalf("updated decision=%#v error=%v", decision, err)
	}
	_, replayed, err = handlers.PublishRoute(t.Context(), writer, clock, routePrincipal, routeCommand)
	if err != nil || !replayed {
		t.Fatalf("old idempotency replay replayed=%v error=%v", replayed, err)
	}
	decision, err = resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "primary", "route-2")
	if err != nil || decision.RouteRevision != "route-2" {
		t.Fatalf("old replay changed current route: decision=%#v error=%v", decision, err)
	}
	stale := configurationRouteCommand("route-3", 1)
	_, _, err = handlers.PublishRoute(t.Context(), writer, clock, routePrincipal, stale)
	if !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("stale CAS error=%v", err)
	}
	var auditCount, receiptCount int
	if err := host.Database().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM "model_audit_events"`).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if err := host.Database().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM "model_configuration_receipts"`).Scan(&receiptCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 4 || receiptCount != 4 {
		t.Fatalf("audit=%d receipts=%d", auditCount, receiptCount)
	}
	var principalType, userID, secretID, grantID, purpose, result string
	if err := host.Database().QueryRowContext(
		t.Context(),
		`SELECT principal_type, user_id, secret_id, grant_id, purpose, result FROM "model_audit_events" WHERE tenant_id = ? AND event = ?`,
		"tenant-a", domain.OperationConnectionPublish,
	).Scan(&principalType, &userID, &secretID, &grantID, &purpose, &result); err != nil {
		t.Fatal(err)
	}
	if principalType != string(domain.PrincipalHuman) || userID != "admin-a" || secretID != "secret-a" ||
		grantID != "grant-a" || purpose != "native_model_provider" || result != "succeeded" {
		t.Fatalf("audit principal=%s user=%s secret=%s grant=%s purpose=%s result=%s", principalType, userID, secretID, grantID, purpose, result)
	}
}

func TestSQLConfigurationWriterKeepsConnectionAndPricingRevisionsImmutable(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	now := configurationWriterTestTime()
	connection := configurationConnection("tenant-a")
	if replayed, err := publishConnectionDirect(t, writer, connection, "mutation-connection-1", now); err != nil || replayed {
		t.Fatalf("connection replayed=%v error=%v", replayed, err)
	}
	if _, err := publishConnectionDirect(t, writer, connection, "mutation-connection-2", now); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("connection accepted a different idempotency key for an existing resource: %v", err)
	}
	changedConnection := connection
	changedConnection.CredentialSecretID = "different-secret"
	if _, err := publishConnectionDirect(t, writer, changedConnection, "mutation-connection-3", now); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("mutable connection revision error=%v", err)
	}
	pricing := domain.PricingRevisionRecord{TenantID: "tenant-a", Pricing: configurationPricing("pricing-1"), Status: "published", Revision: 1}
	if replayed, err := publishPricingDirect(t, writer, pricing, "mutation-pricing-1", now); err != nil || replayed {
		t.Fatalf("pricing replayed=%v error=%v", replayed, err)
	}
	if _, err := publishPricingDirect(t, writer, pricing, "mutation-pricing-2", now); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("pricing accepted a different idempotency key for an existing resource: %v", err)
	}
	changedPricing := pricing
	changedPricing.Pricing.OutputCreditUnitsPerMillion++
	if _, err := publishPricingDirect(t, writer, changedPricing, "mutation-pricing-3", now); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("mutable pricing revision error=%v", err)
	}
}

func TestSQLConfigurationWriterRejectsIdempotencyKeyReuseWithChangedCommand(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	now := configurationWriterTestTime()
	connection := configurationConnection("tenant-a")
	if _, err := publishConnectionDirect(t, writer, connection, "same-mutation", now); err != nil {
		t.Fatal(err)
	}
	changed := connection
	changed.ConnectionRevision = "connection-2"
	if _, err := publishConnectionDirect(t, writer, changed, "same-mutation", now); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("changed idempotency replay error=%v", err)
	}
	var count int
	if err := host.Database().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM "model_provider_connection_revisions"`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("connection rows after idempotency conflict=%d", count)
	}
}

func TestSQLConfigurationWriterRejectsIdempotencyKeyReuseByAnotherActor(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	connection := configurationConnection("tenant-a")
	if _, err := publishConnectionDirect(t, writer, connection, "same-mutation", configurationWriterTestTime()); err != nil {
		t.Fatal(err)
	}
	otherPrincipal := configurationPrincipal("tenant-a", domain.CapabilityConnectionManage)
	otherPrincipal.SubjectID = "admin-b"
	mutation, err := domain.NewConnectionConfigurationMutation(otherPrincipal, "same-mutation", connection)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.PublishConnectionRevision(t.Context(), connection, mutation, configurationWriterTestTime()); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("cross-actor idempotency replay error=%v", err)
	}
}

func TestSQLConfigurationWriterRejectsMutationDigestNotBoundToRecord(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	connection := configurationConnection("tenant-a")
	mutation, err := domain.NewConnectionConfigurationMutation(
		configurationPrincipal("tenant-a", domain.CapabilityConnectionManage), "mutation-1", connection,
	)
	if err != nil {
		t.Fatal(err)
	}
	mutation.CommandDigest = domain.ConfigurationFingerprint("different-command")
	if _, err := writer.PublishConnectionRevision(t.Context(), connection, mutation, configurationWriterTestTime()); !errors.Is(err, domain.ErrConfigurationInvalid) {
		t.Fatalf("unbound mutation digest error=%v", err)
	}
	var connections, receipts, audits int
	for table, target := range map[string]*int{
		"model_provider_connection_revisions": &connections,
		"model_configuration_receipts":        &receipts,
		"model_audit_events":                  &audits,
	} {
		if err := host.Database().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM "`+table+`"`).Scan(target); err != nil {
			t.Fatal(err)
		}
	}
	if connections != 0 || receipts != 0 || audits != 0 {
		t.Fatalf("connections=%d receipts=%d audits=%d", connections, receipts, audits)
	}
}

func TestSQLConfigurationWriterRejectsCrossTenantDependenciesAndPrivateUpstream(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	now := configurationWriterTestTime()
	connection := configurationConnection("tenant-a")
	if _, err := publishConnectionDirect(t, writer, connection, "mutation-connection-1", now); err != nil {
		t.Fatal(err)
	}
	pricing := domain.PricingRevisionRecord{TenantID: "tenant-a", Pricing: configurationPricing("pricing-1"), Status: "published", Revision: 1}
	if _, err := publishPricingDirect(t, writer, pricing, "mutation-pricing-1", now); err != nil {
		t.Fatal(err)
	}
	foreignRoute := configurationRoute("tenant-b", "route-1")
	if _, err := publishRouteDirect(t, writer, foreignRoute, 0, "mutation-route-foreign", now); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("cross-tenant dependency error=%v", err)
	}
	privateConnection := configurationConnection("tenant-b")
	privateConnection.Upstream = "https://169.254.169.254"
	if _, err := publishConnectionDirect(t, writer, privateConnection, "mutation-private", now); !errors.Is(err, domain.ErrConfigurationInvalid) {
		t.Fatalf("private upstream error=%v", err)
	}
}

func TestSQLConfigurationWriterRequiresExpectedRevisionForExistingRoute(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	now := configurationWriterTestTime()
	if _, err := publishConnectionDirect(t, writer, configurationConnection("tenant-a"), "mutation-connection-1", now); err != nil {
		t.Fatal(err)
	}
	pricing := domain.PricingRevisionRecord{TenantID: "tenant-a", Pricing: configurationPricing("pricing-1"), Status: "published", Revision: 1}
	if _, err := publishPricingDirect(t, writer, pricing, "mutation-pricing-1", now); err != nil {
		t.Fatal(err)
	}
	if _, err := publishRouteDirect(t, writer, configurationRoute("tenant-a", "route-1"), 0, "mutation-route-1", now); err != nil {
		t.Fatal(err)
	}
	changed := configurationRoute("tenant-a", "route-2")
	if _, err := publishRouteDirect(t, writer, changed, 0, "mutation-route-2", now); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("missing expected revision error=%v", err)
	}
	if _, err := publishRouteDirect(t, writer, changed, 2, "mutation-route-3", now); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("self expected revision error=%v", err)
	}
	exactCurrent := configurationRoute("tenant-a", "route-1")
	if _, err := publishRouteDirect(t, writer, exactCurrent, 2, "mutation-route-4", now); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("exact content bypassed stale expected revision: %v", err)
	}
}

func TestSQLConfigurationWriterRejectsMalformedIdentifiersWithoutWriting(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	connection := configurationConnection("tenant-a")
	connection.CredentialGrantID = "../foreign"
	if _, err := publishConnectionDirect(t, writer, connection, "mutation-invalid", configurationWriterTestTime()); !errors.Is(err, domain.ErrConfigurationInvalid) {
		t.Fatalf("malformed grant error=%v", err)
	}
	var count int
	if err := host.Database().QueryRowContext(
		t.Context(), `SELECT COUNT(*) FROM "model_provider_connection_revisions"`,
	).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("invalid connection rows=%d", count)
	}
}

func TestSQLConfigurationWriterAllowsOnlyOneConcurrentCASWinner(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	now := configurationWriterTestTime()
	if _, err := publishConnectionDirect(t, writer, configurationConnection("tenant-a"), "mutation-connection-1", now); err != nil {
		t.Fatal(err)
	}
	pricing := domain.PricingRevisionRecord{TenantID: "tenant-a", Pricing: configurationPricing("pricing-1"), Status: "published", Revision: 1}
	if _, err := publishPricingDirect(t, writer, pricing, "mutation-pricing-1", now); err != nil {
		t.Fatal(err)
	}
	if _, err := publishRouteDirect(t, writer, configurationRoute("tenant-a", "route-1"), 0, "mutation-route-1", now); err != nil {
		t.Fatal(err)
	}

	var wait sync.WaitGroup
	results := make(chan error, 2)
	for _, revision := range []string{"route-2a", "route-2b"} {
		wait.Add(1)
		go func(revision string) {
			defer wait.Done()
			candidate := configurationRoute("tenant-a", revision)
			_, publishErr := publishRouteDirect(t, writer, candidate, 1, "mutation-"+revision, now)
			results <- publishErr
		}(revision)
	}
	wait.Wait()
	close(results)
	succeeded, conflicted := 0, 0
	for result := range results {
		switch {
		case result == nil:
			succeeded++
		case errors.Is(result, domain.ErrConfigurationConflict):
			conflicted++
		default:
			t.Fatalf("unexpected concurrent result=%v", result)
		}
	}
	if succeeded != 1 || conflicted != 1 {
		t.Fatalf("succeeded=%d conflicted=%d", succeeded, conflicted)
	}
}

func TestSQLConfigurationWriterRevokesConnectionAndCannotReactivateSameRevision(t *testing.T) {
	host, resolver := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	clock := configurationClock{now: configurationWriterTestTime()}
	connectionPrincipal := configurationPrincipal("tenant-a", domain.CapabilityConnectionManage)
	if _, _, err := handlers.PublishConnection(t.Context(), writer, clock, connectionPrincipal, validConnectionCommand()); err != nil {
		t.Fatal(err)
	}
	pricingPrincipal := configurationPrincipal("tenant-a", domain.CapabilityPricingManage)
	if _, _, err := handlers.PublishPricing(
		t.Context(), writer, clock, pricingPrincipal,
		handlers.PublishPricingCommand{MutationID: "mutation-pricing-1", Pricing: configurationPricing("pricing-1")},
	); err != nil {
		t.Fatal(err)
	}
	routePrincipal := configurationPrincipal("tenant-a", domain.CapabilityRouteManage)
	if _, _, err := handlers.PublishRoute(t.Context(), writer, clock, routePrincipal, configurationRouteCommand("route-1", 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "primary", "route-1"); err != nil {
		t.Fatal(err)
	}
	revoke := handlers.RevokeConnectionCommand{
		MutationID: "mutation-revoke-1", ConnectionKey: "provider", ConnectionRevision: "connection-1", ExpectedRevision: 1,
	}
	revision, replayed, err := handlers.RevokeConnection(t.Context(), writer, clock, connectionPrincipal, revoke)
	if err != nil || replayed || revision != 2 {
		t.Fatalf("revoke revision=%d replayed=%v error=%v", revision, replayed, err)
	}
	if _, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "primary", "route-1"); !errors.Is(err, domain.ErrRouteUnavailable) {
		t.Fatalf("revoked connection remained routable: %v", err)
	}
	revision, replayed, err = handlers.RevokeConnection(t.Context(), writer, clock, connectionPrincipal, revoke)
	if err != nil || !replayed || revision != 2 {
		t.Fatalf("revoke replay revision=%d replayed=%v error=%v", revision, replayed, err)
	}
	staleRevoke := revoke
	staleRevoke.MutationID = "mutation-revoke-stale"
	if _, _, err := handlers.RevokeConnection(t.Context(), writer, clock, connectionPrincipal, staleRevoke); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("stale revoke error=%v", err)
	}
	republish := validConnectionCommand()
	republish.MutationID = "mutation-republish"
	if _, _, err := handlers.PublishConnection(t.Context(), writer, clock, connectionPrincipal, republish); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("reactivated immutable connection revision error=%v", err)
	}
	foreignPrincipal := configurationPrincipal("tenant-b", domain.CapabilityConnectionManage)
	foreignRevoke := revoke
	foreignRevoke.MutationID = "mutation-foreign-revoke"
	if _, _, err := handlers.RevokeConnection(t.Context(), writer, clock, foreignPrincipal, foreignRevoke); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("cross-tenant revoke error=%v", err)
	}
}

func TestSQLConfigurationWriterDisablesAndExplicitlyReenablesRouteWithCAS(t *testing.T) {
	host, resolver := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	clock := configurationClock{now: configurationWriterTestTime()}
	if _, _, err := handlers.PublishConnection(
		t.Context(), writer, clock, configurationPrincipal("tenant-a", domain.CapabilityConnectionManage), validConnectionCommand(),
	); err != nil {
		t.Fatal(err)
	}
	if _, _, err := handlers.PublishPricing(
		t.Context(), writer, clock, configurationPrincipal("tenant-a", domain.CapabilityPricingManage),
		handlers.PublishPricingCommand{MutationID: "mutation-pricing-1", Pricing: configurationPricing("pricing-1")},
	); err != nil {
		t.Fatal(err)
	}
	principal := configurationPrincipal("tenant-a", domain.CapabilityRouteManage)
	if _, _, err := handlers.PublishRoute(t.Context(), writer, clock, principal, configurationRouteCommand("route-1", 0)); err != nil {
		t.Fatal(err)
	}
	disable := handlers.DisableRouteCommand{
		MutationID: "mutation-disable-1", RouteKey: "primary", ExpectedRevision: 1,
		DisabledRouteRevision: "route-disabled-1",
	}
	revision, replayed, err := handlers.DisableRoute(t.Context(), writer, clock, principal, disable)
	if err != nil || replayed || revision != 2 {
		t.Fatalf("disable revision=%d replayed=%v error=%v", revision, replayed, err)
	}
	if _, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "primary", "route-disabled-1"); !errors.Is(err, domain.ErrRouteUnavailable) {
		t.Fatalf("disabled route remained routable: %v", err)
	}
	revision, replayed, err = handlers.DisableRoute(t.Context(), writer, clock, principal, disable)
	if err != nil || !replayed || revision != 2 {
		t.Fatalf("disable replay revision=%d replayed=%v error=%v", revision, replayed, err)
	}
	stale := disable
	stale.MutationID = "mutation-disable-stale"
	stale.DisabledRouteRevision = "route-disabled-2"
	if _, _, err := handlers.DisableRoute(t.Context(), writer, clock, principal, stale); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("stale disable error=%v", err)
	}
	reenable := configurationRouteCommand("route-2", 2)
	reenable.MutationID = "mutation-reenable"
	if _, _, err := handlers.PublishRoute(t.Context(), writer, clock, principal, reenable); err != nil {
		t.Fatal(err)
	}
	decision, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "primary", "route-2")
	if err != nil || decision.RouteRevision != "route-2" {
		t.Fatalf("reenabled decision=%#v error=%v", decision, err)
	}
}

func TestSQLConfigurationWriterRetiresPricingAndImmediatelyStopsRoutes(t *testing.T) {
	host, resolver := openTestRouteResolver(t)
	writer, err := NewSQLConfigurationWriter(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewSQLConfigurationReader(host.Database(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	clock := configurationClock{now: configurationWriterTestTime()}
	if _, _, err := handlers.PublishConnection(
		t.Context(), writer, clock, configurationPrincipal("tenant-a", domain.CapabilityConnectionManage), validConnectionCommand(),
	); err != nil {
		t.Fatal(err)
	}
	pricingPrincipal := configurationPrincipal("tenant-a", domain.CapabilityPricingManage)
	pricingCommand := handlers.PublishPricingCommand{MutationID: "mutation-pricing-1", Pricing: configurationPricing("pricing-1")}
	if _, _, err := handlers.PublishPricing(t.Context(), writer, clock, pricingPrincipal, pricingCommand); err != nil {
		t.Fatal(err)
	}
	if _, _, err := handlers.PublishPricing(
		t.Context(), writer, clock, configurationPrincipal("tenant-b", domain.CapabilityPricingManage), pricingCommand,
	); err != nil {
		t.Fatal(err)
	}
	if _, _, err := handlers.PublishRoute(
		t.Context(), writer, clock, configurationPrincipal("tenant-a", domain.CapabilityRouteManage),
		configurationRouteCommand("route-1", 0),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "primary", "route-1"); err != nil {
		t.Fatal(err)
	}
	retireCommand := handlers.RetirePricingCommand{MutationID: "mutation-retire-1", PricingRevision: "pricing-1", ExpectedRevision: 1}
	revision, replayed, err := handlers.RetirePricing(t.Context(), writer, clock, pricingPrincipal, retireCommand)
	if err != nil || replayed || revision != 2 {
		t.Fatalf("retire revision=%d replayed=%v error=%v", revision, replayed, err)
	}
	if _, err := resolver.Resolve(t.Context(), validRoutePrincipal("tenant-a"), "primary", "route-1"); !errors.Is(err, domain.ErrRouteUnavailable) {
		t.Fatalf("route with retired pricing remained available: %v", err)
	}
	items, err := reader.ListPricingRevisions(t.Context(), "tenant-a", handlers.PricingRevisionCursor{}, 10)
	if err != nil || len(items) != 1 || items[0].Status != pricingRevisionRetired || items[0].Revision != 2 {
		t.Fatalf("pricing=%#v error=%v", items, err)
	}
	foreignItems, err := reader.ListPricingRevisions(t.Context(), "tenant-b", handlers.PricingRevisionCursor{}, 10)
	if err != nil || len(foreignItems) != 1 || foreignItems[0].Status != pricingRevisionPublished {
		t.Fatalf("foreign pricing=%#v error=%v", foreignItems, err)
	}
	revision, replayed, err = handlers.RetirePricing(t.Context(), writer, clock, pricingPrincipal, retireCommand)
	if err != nil || !replayed || revision != 2 {
		t.Fatalf("retire replay revision=%d replayed=%v error=%v", revision, replayed, err)
	}
	staleRetire := retireCommand
	staleRetire.MutationID = "mutation-retire-stale"
	if _, _, err := handlers.RetirePricing(t.Context(), writer, clock, pricingPrincipal, staleRetire); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("stale retirement error=%v", err)
	}
	pricingCommand.MutationID = "mutation-pricing-republish"
	if _, _, err := handlers.PublishPricing(t.Context(), writer, clock, pricingPrincipal, pricingCommand); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("retired pricing revision was republished: %v", err)
	}
	update := configurationRouteCommand("route-2", 1)
	update.MutationID = "mutation-route-after-retire"
	if _, _, err := handlers.PublishRoute(
		t.Context(), writer, clock, configurationPrincipal("tenant-a", domain.CapabilityRouteManage), update,
	); !errors.Is(err, domain.ErrConfigurationConflict) {
		t.Fatalf("route accepted retired pricing revision: %v", err)
	}
	var status string
	if err := host.Database().QueryRowContext(
		t.Context(), `SELECT status FROM "model_pricing_revisions" WHERE tenant_id = ? AND pricing_revision = ?`,
		"tenant-a", "pricing-1",
	).Scan(&status); err != nil || status != pricingRevisionRetired {
		t.Fatalf("status=%q error=%v", status, err)
	}
	var auditCount int
	if err := host.Database().QueryRowContext(
		t.Context(), `SELECT COUNT(*) FROM "model_audit_events" WHERE tenant_id = ? AND event = ? AND pricing_revision = ?`,
		"tenant-a", domain.OperationPricingRetire, "pricing-1",
	).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("retirement audit count=%d error=%v", auditCount, err)
	}
}

func publishConnectionDirect(
	t *testing.T,
	writer *SQLConfigurationWriter,
	connection domain.ProviderConnectionRevision,
	mutationID string,
	now time.Time,
) (bool, error) {
	t.Helper()
	mutation, err := domain.NewConnectionConfigurationMutation(
		configurationPrincipal(connection.TenantID, domain.CapabilityConnectionManage), mutationID, connection,
	)
	if err != nil {
		t.Fatal(err)
	}
	return writer.PublishConnectionRevision(t.Context(), connection, mutation, now)
}

func publishPricingDirect(
	t *testing.T,
	writer *SQLConfigurationWriter,
	pricing domain.PricingRevisionRecord,
	mutationID string,
	now time.Time,
) (bool, error) {
	t.Helper()
	mutation, err := domain.NewPricingConfigurationMutation(
		configurationPrincipal(pricing.TenantID, domain.CapabilityPricingManage), mutationID, pricing,
	)
	if err != nil {
		t.Fatal(err)
	}
	return writer.PublishPricingRevision(t.Context(), pricing, mutation, now)
}

func publishRouteDirect(
	t *testing.T,
	writer *SQLConfigurationWriter,
	route domain.RouteDefinition,
	expectedRevision int64,
	mutationID string,
	now time.Time,
) (bool, error) {
	t.Helper()
	route.Revision = expectedRevision + 1
	mutation, err := domain.NewRouteConfigurationMutation(
		configurationPrincipal(route.TenantID, domain.CapabilityRouteManage), mutationID, route, expectedRevision,
	)
	if err != nil {
		t.Fatal(err)
	}
	return writer.PublishRoute(t.Context(), route, expectedRevision, mutation, now)
}

type configurationClock struct {
	now time.Time
}

func (clock configurationClock) Now() time.Time {
	return clock.now
}

func configurationPrincipal(tenantID string, capabilities ...string) domain.ManagementPrincipal {
	grants := make(map[string]struct{}, len(capabilities))
	for _, capability := range capabilities {
		grants[capability] = struct{}{}
	}
	return domain.ManagementPrincipal{
		TenantID: tenantID, SubjectID: "admin-a", AuthorizationRevision: "authorization-1", Capabilities: grants,
	}
}

func validConnectionCommand() handlers.PublishConnectionCommand {
	return handlers.PublishConnectionCommand{
		MutationID: "mutation-connection-1", ConnectionKey: "provider", ConnectionRevision: "connection-1", Provider: "openai",
		Upstream: "https://api.openai.com", CredentialSecretID: "secret-a", CredentialGrantID: "grant-a",
		CredentialPurpose: "native_model_provider", AuthScheme: "bearer",
	}
}

func configurationConnection(tenantID string) domain.ProviderConnectionRevision {
	return domain.ProviderConnectionRevision{
		TenantID: tenantID, ConnectionKey: "provider", ConnectionRevision: "connection-1", Provider: "openai",
		Upstream: "https://api.openai.com", CredentialSecretID: "secret-a", CredentialGrantID: "grant-a",
		CredentialPurpose: "native_model_provider", AuthScheme: "bearer", Status: "active", Revision: 1,
	}
}

func configurationPricing(revision string) domain.PricingSnapshot {
	return domain.PricingSnapshot{
		PricingRevision: revision, Currency: "USD", InputProviderMicrosPerMillion: 1_000_000,
		OutputProviderMicrosPerMillion: 2_000_000, CacheReadProviderMicrosPerMillion: 100_000,
		CacheWriteProviderMicrosPerMillion: 200_000, InputCreditUnitsPerMillion: 1_000_000,
		OutputCreditUnitsPerMillion: 2_000_000, CacheReadCreditUnitsPerMillion: 100_000,
		CacheWriteCreditUnitsPerMillion: 200_000,
	}
}

func configurationRouteCommand(revision string, expected int64) handlers.PublishRouteCommand {
	return handlers.PublishRouteCommand{
		MutationID: "mutation-" + revision, RouteKey: "primary", RouteRevision: revision, ExpectedRevision: expected,
		ConnectionKey: "provider", ConnectionRevision: "connection-1", PricingRevision: "pricing-1",
		Protocol: domain.ProtocolOpenAIResponses, UpstreamModel: "gpt-5", MaxRequestBytes: 1024 * 1024,
		MaxOutputTokens: 4096, MaxRequestsPerMinute: 60, MaxConcurrentInvocations: 10,
		MaxInvocationDurationMillis: 60_000,
	}
}

func configurationRoute(tenantID, revision string) domain.RouteDefinition {
	return domain.RouteDefinition{
		TenantID: tenantID, RouteKey: "primary", RouteRevision: revision, ConnectionKey: "provider",
		ConnectionRevision: "connection-1", PricingRevision: "pricing-1", Protocol: domain.ProtocolOpenAIResponses,
		UpstreamModel: "gpt-5", MaxRequestBytes: 1024 * 1024, MaxOutputTokens: 4096,
		MaxRequestsPerMinute: 60, MaxConcurrentInvocations: 10, MaxInvocationDurationMillis: 60_000,
		Status: "published",
	}
}

func configurationWriterTestTime() time.Time {
	return time.Date(2026, time.December, 8, 12, 0, 0, 0, time.UTC)
}
