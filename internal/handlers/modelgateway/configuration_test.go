package modelgateway

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestPublishConnectionDerivesTenantFromManagementPrincipal(t *testing.T) {
	capabilities := &configurationCapabilityStub{}
	principal := validManagementPrincipal(domain.CapabilityConnectionManage)
	connection, replayed, err := PublishConnection(
		t.Context(), capabilities, fixedClock{now: configurationTestTime()}, principal,
		PublishConnectionCommand{
			MutationID: " mutation-1 ", ConnectionKey: " provider ", ConnectionRevision: " revision-1 ", Provider: " openai ",
			Upstream: " https://api.openai.com ", CredentialSecretID: " secret-a ",
			CredentialGrantID: " grant-a ", CredentialPurpose: " native_model_provider ", AuthScheme: " bearer ",
		},
	)
	if err != nil || replayed {
		t.Fatalf("connection=%#v replayed=%v error=%v", connection, replayed, err)
	}
	if capabilities.connectionCalls != 1 || connection.TenantID != "tenant-a" ||
		capabilities.connection.TenantID != principal.TenantID || capabilities.connection.CredentialSecretID != "secret-a" {
		t.Fatalf("published connection=%#v captured=%#v", connection, capabilities.connection)
	}
}

func TestConfigurationPublishingRejectsUnauthorizedOrUnsafeInputBeforeCapability(t *testing.T) {
	capabilities := &configurationCapabilityStub{}
	principal := validManagementPrincipal()
	_, _, err := PublishConnection(
		t.Context(), capabilities, fixedClock{now: configurationTestTime()}, principal,
		PublishConnectionCommand{
			MutationID: "mutation-1", ConnectionKey: "provider", ConnectionRevision: "revision-1", Provider: "openai",
			Upstream: "https://169.254.169.254", CredentialSecretID: "secret-a", CredentialGrantID: "grant-a",
			CredentialPurpose: "native_model_provider", AuthScheme: "bearer",
		},
	)
	if !errors.Is(err, domain.ErrForbidden) || capabilities.connectionCalls != 0 {
		t.Fatalf("missing capability error=%v calls=%d", err, capabilities.connectionCalls)
	}
	principal = validManagementPrincipal(domain.CapabilityConnectionManage)
	_, _, err = PublishConnection(
		t.Context(), capabilities, fixedClock{now: configurationTestTime()}, principal,
		PublishConnectionCommand{
			MutationID: "mutation-1", ConnectionKey: "provider", ConnectionRevision: "revision-1", Provider: "openai",
			Upstream: "https://169.254.169.254", CredentialSecretID: "secret-a", CredentialGrantID: "grant-a",
			CredentialPurpose: "native_model_provider", AuthScheme: "bearer",
		},
	)
	if !errors.Is(err, domain.ErrConfigurationInvalid) || capabilities.connectionCalls != 0 {
		t.Fatalf("private upstream error=%v calls=%d", err, capabilities.connectionCalls)
	}
}

func TestPublishPricingAndRouteDeriveTenantAndFreezePublishedState(t *testing.T) {
	capabilities := &configurationCapabilityStub{}
	pricingPrincipal := validManagementPrincipal(domain.CapabilityPricingManage)
	pricing, _, err := PublishPricing(
		t.Context(), capabilities, fixedClock{now: configurationTestTime()}, pricingPrincipal,
		PublishPricingCommand{MutationID: "mutation-pricing-1", Pricing: validPricingSnapshot("pricing-1")},
	)
	if err != nil || capabilities.pricingCalls != 1 || pricing.TenantID != "tenant-a" || pricing.Status != "published" {
		t.Fatalf("pricing=%#v calls=%d error=%v", pricing, capabilities.pricingCalls, err)
	}
	routePrincipal := validManagementPrincipal(domain.CapabilityRouteManage)
	route, _, err := PublishRoute(
		t.Context(), capabilities, fixedClock{now: configurationTestTime()}, routePrincipal,
		validPublishRouteCommand("route-1", 0),
	)
	if err != nil || capabilities.routeCalls != 1 || route.TenantID != "tenant-a" || route.Status != "published" ||
		route.Revision != 1 || capabilities.expectedRevision != 0 {
		t.Fatalf("route=%#v calls=%d expected=%d error=%v", route, capabilities.routeCalls, capabilities.expectedRevision, err)
	}
}

func TestConfigurationCommandsCannotCarryTenantIdentity(t *testing.T) {
	for _, command := range []any{
		PublishConnectionCommand{}, PublishPricingCommand{}, PublishRouteCommand{},
		RevokeConnectionCommand{}, RetirePricingCommand{}, DisableRouteCommand{},
	} {
		typeOf := reflect.TypeOf(command)
		for index := 0; index < typeOf.NumField(); index++ {
			name := typeOf.Field(index).Name
			if name == "TenantID" || name == "Tenant" || name == "OwnerTenantID" {
				t.Fatalf("%s exposes caller-controlled tenant field %s", typeOf.Name(), name)
			}
		}
	}
}

func TestConfigurationLifecycleActionsDeriveTenantFromPrincipal(t *testing.T) {
	capabilities := &configurationCapabilityStub{}
	connectionPrincipal := validManagementPrincipal(domain.CapabilityConnectionManage)
	revision, replayed, err := RevokeConnection(
		t.Context(), capabilities, fixedClock{now: configurationTestTime()}, connectionPrincipal,
		RevokeConnectionCommand{
			MutationID: " mutation-revoke ", ConnectionKey: " provider ", ConnectionRevision: " connection-1 ",
			ExpectedRevision: 1,
		},
	)
	if err != nil || replayed || revision != 2 || capabilities.revokeCalls != 1 || capabilities.tenantID != "tenant-a" ||
		capabilities.mutation.Operation != domain.OperationConnectionRevoke {
		t.Fatalf("revoke revision=%d replayed=%v calls=%d tenant=%q mutation=%#v error=%v", revision, replayed, capabilities.revokeCalls, capabilities.tenantID, capabilities.mutation, err)
	}
	pricingPrincipal := validManagementPrincipal(domain.CapabilityPricingManage)
	revision, replayed, err = RetirePricing(
		t.Context(), capabilities, fixedClock{now: configurationTestTime()}, pricingPrincipal,
		RetirePricingCommand{MutationID: " mutation-retire ", PricingRevision: " pricing-1 ", ExpectedRevision: 1},
	)
	if err != nil || replayed || revision != 2 || capabilities.retireCalls != 1 || capabilities.tenantID != "tenant-a" ||
		capabilities.mutation.Operation != domain.OperationPricingRetire {
		t.Fatalf("retire revision=%d replayed=%v calls=%d tenant=%q mutation=%#v error=%v", revision, replayed, capabilities.retireCalls, capabilities.tenantID, capabilities.mutation, err)
	}
	routePrincipal := validManagementPrincipal(domain.CapabilityRouteManage)
	revision, replayed, err = DisableRoute(
		t.Context(), capabilities, fixedClock{now: configurationTestTime()}, routePrincipal,
		DisableRouteCommand{
			MutationID: "mutation-disable", RouteKey: "primary", ExpectedRevision: 1,
			DisabledRouteRevision: "route-disabled-1",
		},
	)
	if err != nil || replayed || revision != 2 || capabilities.disableCalls != 1 || capabilities.expectedRevision != 1 ||
		capabilities.disabledRevision != "route-disabled-1" || capabilities.mutation.Operation != domain.OperationRouteDisable {
		t.Fatalf("disable revision=%d replayed=%v calls=%d expected=%d disabled=%q mutation=%#v error=%v", revision, replayed, capabilities.disableCalls, capabilities.expectedRevision, capabilities.disabledRevision, capabilities.mutation, err)
	}
}

type configurationCapabilityStub struct {
	connectionCalls  int
	pricingCalls     int
	routeCalls       int
	revokeCalls      int
	retireCalls      int
	disableCalls     int
	tenantID         string
	disabledRevision string
	connection       domain.ProviderConnectionRevision
	pricing          domain.PricingRevisionRecord
	route            domain.RouteDefinition
	mutation         domain.ConfigurationMutation
	expectedRevision int64
}

func (stub *configurationCapabilityStub) PublishConnectionRevision(
	_ context.Context,
	connection domain.ProviderConnectionRevision,
	mutation domain.ConfigurationMutation,
	_ time.Time,
) (bool, error) {
	stub.connectionCalls++
	stub.connection = connection
	stub.mutation = mutation
	return false, nil
}

func (stub *configurationCapabilityStub) PublishPricingRevision(
	_ context.Context,
	pricing domain.PricingRevisionRecord,
	mutation domain.ConfigurationMutation,
	_ time.Time,
) (bool, error) {
	stub.pricingCalls++
	stub.pricing = pricing
	stub.mutation = mutation
	return false, nil
}

func (stub *configurationCapabilityStub) PublishRoute(
	_ context.Context,
	route domain.RouteDefinition,
	expectedRevision int64,
	mutation domain.ConfigurationMutation,
	_ time.Time,
) (bool, error) {
	stub.routeCalls++
	stub.route = route
	stub.expectedRevision = expectedRevision
	stub.mutation = mutation
	return false, nil
}

func (stub *configurationCapabilityStub) RevokeConnectionRevision(
	_ context.Context,
	tenantID, _, _ string,
	expectedRevision int64,
	mutation domain.ConfigurationMutation,
	_ time.Time,
) (bool, error) {
	stub.revokeCalls++
	stub.tenantID = tenantID
	stub.expectedRevision = expectedRevision
	stub.mutation = mutation
	return false, nil
}

func (stub *configurationCapabilityStub) RetirePricingRevision(
	_ context.Context,
	tenantID, _ string,
	expectedRevision int64,
	mutation domain.ConfigurationMutation,
	_ time.Time,
) (bool, error) {
	stub.retireCalls++
	stub.tenantID = tenantID
	stub.expectedRevision = expectedRevision
	stub.mutation = mutation
	return false, nil
}

func (stub *configurationCapabilityStub) DisableRoute(
	_ context.Context,
	tenantID, _, disabledRevision string,
	expectedRevision int64,
	mutation domain.ConfigurationMutation,
	_ time.Time,
) (bool, error) {
	stub.disableCalls++
	stub.tenantID = tenantID
	stub.expectedRevision = expectedRevision
	stub.disabledRevision = disabledRevision
	stub.mutation = mutation
	return false, nil
}

func validManagementPrincipal(capabilities ...string) domain.ManagementPrincipal {
	grants := make(map[string]struct{}, len(capabilities))
	for _, capability := range capabilities {
		grants[capability] = struct{}{}
	}
	return domain.ManagementPrincipal{
		TenantID: "tenant-a", SubjectID: "admin-a", AuthorizationRevision: "authorization-1", Capabilities: grants,
	}
}

func validPricingSnapshot(revision string) domain.PricingSnapshot {
	return domain.PricingSnapshot{
		PricingRevision: revision, Currency: "USD", InputProviderMicrosPerMillion: 1_000_000,
		OutputProviderMicrosPerMillion: 2_000_000, CacheReadProviderMicrosPerMillion: 100_000,
		CacheWriteProviderMicrosPerMillion: 200_000, InputCreditUnitsPerMillion: 1_000_000,
		OutputCreditUnitsPerMillion: 2_000_000, CacheReadCreditUnitsPerMillion: 100_000,
		CacheWriteCreditUnitsPerMillion: 200_000,
	}
}

func validPublishRouteCommand(revision string, expected int64) PublishRouteCommand {
	return PublishRouteCommand{
		MutationID: "mutation-" + revision, RouteKey: "primary", RouteRevision: revision, ExpectedRevision: expected,
		ConnectionKey: "provider", ConnectionRevision: "connection-1", PricingRevision: "pricing-1",
		Protocol: domain.ProtocolOpenAIResponses, UpstreamModel: "gpt-5", MaxRequestBytes: 1024 * 1024,
		MaxOutputTokens: 4096, MaxRequestsPerMinute: 60, MaxConcurrentInvocations: 10,
		MaxInvocationDurationMillis: 60_000,
	}
}

func configurationTestTime() time.Time {
	return time.Date(2026, time.December, 8, 12, 0, 0, 0, time.UTC)
}
