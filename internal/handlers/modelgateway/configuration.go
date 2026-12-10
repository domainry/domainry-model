package modelgateway

import (
	"context"
	"math"
	"strings"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	"github.com/domainry/praxis-llm-gateway/internal/security/netpolicy"
)

type PublishConnectionCapabilities interface {
	PublishConnectionRevision(context.Context, domain.ProviderConnectionRevision, domain.ConfigurationMutation, time.Time) (bool, error)
}

type PublishPricingCapabilities interface {
	PublishPricingRevision(context.Context, domain.PricingRevisionRecord, domain.ConfigurationMutation, time.Time) (bool, error)
}

type RetirePricingCapabilities interface {
	RetirePricingRevision(context.Context, string, string, int64, domain.ConfigurationMutation, time.Time) (bool, error)
}

type PublishRouteCapabilities interface {
	PublishRoute(context.Context, domain.RouteDefinition, int64, domain.ConfigurationMutation, time.Time) (bool, error)
}

type RevokeConnectionCapabilities interface {
	RevokeConnectionRevision(context.Context, string, string, string, int64, domain.ConfigurationMutation, time.Time) (bool, error)
}

type DisableRouteCapabilities interface {
	DisableRoute(context.Context, string, string, string, int64, domain.ConfigurationMutation, time.Time) (bool, error)
}

type PublishConnectionCommand struct {
	MutationID         string
	ConnectionKey      string
	ConnectionRevision string
	Provider           string
	Upstream           string
	CredentialSecretID string
	CredentialGrantID  string
	CredentialPurpose  string
	AuthScheme         string
	AuthHeaderName     string
}

func (command PublishConnectionCommand) normalize() PublishConnectionCommand {
	command.MutationID = strings.TrimSpace(command.MutationID)
	command.ConnectionKey = strings.TrimSpace(command.ConnectionKey)
	command.ConnectionRevision = strings.TrimSpace(command.ConnectionRevision)
	command.Provider = strings.TrimSpace(command.Provider)
	command.Upstream = strings.TrimSpace(command.Upstream)
	command.CredentialSecretID = strings.TrimSpace(command.CredentialSecretID)
	command.CredentialGrantID = strings.TrimSpace(command.CredentialGrantID)
	command.CredentialPurpose = strings.TrimSpace(command.CredentialPurpose)
	command.AuthScheme = strings.TrimSpace(command.AuthScheme)
	command.AuthHeaderName = strings.TrimSpace(command.AuthHeaderName)
	return command
}

func PublishConnection(
	ctx context.Context,
	capabilities PublishConnectionCapabilities,
	clock Clock,
	principal domain.ManagementPrincipal,
	command PublishConnectionCommand,
) (domain.ProviderConnectionRevision, bool, error) {
	if ctx == nil || capabilities == nil || clock == nil || principal.Validate(domain.CapabilityConnectionManage) != nil {
		return domain.ProviderConnectionRevision{}, false, domain.ErrForbidden
	}
	command = command.normalize()
	connection := domain.ProviderConnectionRevision{
		TenantID: principal.TenantID, ConnectionKey: command.ConnectionKey,
		ConnectionRevision: command.ConnectionRevision, Provider: command.Provider, Upstream: command.Upstream,
		CredentialSecretID: command.CredentialSecretID, CredentialGrantID: command.CredentialGrantID,
		CredentialPurpose: command.CredentialPurpose, AuthScheme: command.AuthScheme,
		AuthHeaderName: command.AuthHeaderName, Status: "active", Revision: 1,
	}
	if connection.Validate() != nil {
		return domain.ProviderConnectionRevision{}, false, domain.ErrConfigurationInvalid
	}
	if _, err := netpolicy.ParseHTTPSOrigin(connection.Upstream); err != nil {
		return domain.ProviderConnectionRevision{}, false, domain.ErrConfigurationInvalid
	}
	mutation, err := domain.NewConnectionConfigurationMutation(principal, command.MutationID, connection)
	if err != nil {
		return domain.ProviderConnectionRevision{}, false, domain.ErrForbidden
	}
	now := clock.Now().UTC()
	if now.IsZero() {
		return domain.ProviderConnectionRevision{}, false, domain.ErrConfigurationUnavailable
	}
	replayed, err := capabilities.PublishConnectionRevision(ctx, connection, mutation, now)
	if err != nil {
		return domain.ProviderConnectionRevision{}, false, err
	}
	return connection, replayed, nil
}

type PublishPricingCommand struct {
	MutationID string
	Pricing    domain.PricingSnapshot
}

func PublishPricing(
	ctx context.Context,
	capabilities PublishPricingCapabilities,
	clock Clock,
	principal domain.ManagementPrincipal,
	command PublishPricingCommand,
) (domain.PricingRevisionRecord, bool, error) {
	if ctx == nil || capabilities == nil || clock == nil || principal.Validate(domain.CapabilityPricingManage) != nil {
		return domain.PricingRevisionRecord{}, false, domain.ErrForbidden
	}
	command.Pricing.PricingRevision = strings.TrimSpace(command.Pricing.PricingRevision)
	command.Pricing.Currency = strings.TrimSpace(command.Pricing.Currency)
	command.MutationID = strings.TrimSpace(command.MutationID)
	record := domain.PricingRevisionRecord{
		TenantID: principal.TenantID, Pricing: command.Pricing, Status: "published", Revision: 1,
	}
	if record.Validate() != nil {
		return domain.PricingRevisionRecord{}, false, domain.ErrConfigurationInvalid
	}
	mutation, err := domain.NewPricingConfigurationMutation(principal, command.MutationID, record)
	if err != nil {
		return domain.PricingRevisionRecord{}, false, domain.ErrForbidden
	}
	now := clock.Now().UTC()
	if now.IsZero() {
		return domain.PricingRevisionRecord{}, false, domain.ErrConfigurationUnavailable
	}
	replayed, err := capabilities.PublishPricingRevision(ctx, record, mutation, now)
	if err != nil {
		return domain.PricingRevisionRecord{}, false, err
	}
	return record, replayed, nil
}

type RetirePricingCommand struct {
	MutationID       string
	PricingRevision  string
	ExpectedRevision int64
}

func RetirePricing(
	ctx context.Context,
	capabilities RetirePricingCapabilities,
	clock Clock,
	principal domain.ManagementPrincipal,
	command RetirePricingCommand,
) (int64, bool, error) {
	command.MutationID = strings.TrimSpace(command.MutationID)
	command.PricingRevision = strings.TrimSpace(command.PricingRevision)
	if ctx == nil || capabilities == nil || clock == nil ||
		principal.Validate(domain.CapabilityPricingManage) != nil ||
		!domain.ValidConfigurationIdentifier(command.PricingRevision) ||
		command.ExpectedRevision < 1 || command.ExpectedRevision == math.MaxInt64 {
		return 0, false, domain.ErrForbidden
	}
	mutation, err := domain.NewPricingRetireMutation(
		principal, command.MutationID, command.PricingRevision, command.ExpectedRevision,
	)
	if err != nil {
		return 0, false, domain.ErrForbidden
	}
	now := clock.Now().UTC()
	if now.IsZero() {
		return 0, false, domain.ErrConfigurationUnavailable
	}
	replayed, err := capabilities.RetirePricingRevision(
		ctx, principal.TenantID, command.PricingRevision, command.ExpectedRevision, mutation, now,
	)
	if err != nil {
		return 0, false, err
	}
	return command.ExpectedRevision + 1, replayed, nil
}

type PublishRouteCommand struct {
	MutationID                  string
	RouteKey                    string
	RouteRevision               string
	ExpectedRevision            int64
	ConnectionKey               string
	ConnectionRevision          string
	PricingRevision             string
	Protocol                    domain.Protocol
	UpstreamModel               string
	MaxRequestBytes             int64
	MaxOutputTokens             int64
	MaxRequestsPerMinute        int64
	MaxConcurrentInvocations    int64
	MaxInvocationDurationMillis int64
}

func (command PublishRouteCommand) normalize() PublishRouteCommand {
	command.MutationID = strings.TrimSpace(command.MutationID)
	command.RouteKey = strings.TrimSpace(command.RouteKey)
	command.RouteRevision = strings.TrimSpace(command.RouteRevision)
	command.ConnectionKey = strings.TrimSpace(command.ConnectionKey)
	command.ConnectionRevision = strings.TrimSpace(command.ConnectionRevision)
	command.PricingRevision = strings.TrimSpace(command.PricingRevision)
	command.UpstreamModel = strings.TrimSpace(command.UpstreamModel)
	return command
}

func PublishRoute(
	ctx context.Context,
	capabilities PublishRouteCapabilities,
	clock Clock,
	principal domain.ManagementPrincipal,
	command PublishRouteCommand,
) (domain.RouteDefinition, bool, error) {
	if ctx == nil || capabilities == nil || clock == nil || principal.Validate(domain.CapabilityRouteManage) != nil {
		return domain.RouteDefinition{}, false, domain.ErrForbidden
	}
	command = command.normalize()
	route := domain.RouteDefinition{
		TenantID: principal.TenantID, RouteKey: command.RouteKey, RouteRevision: command.RouteRevision,
		ConnectionKey: command.ConnectionKey, ConnectionRevision: command.ConnectionRevision,
		PricingRevision: command.PricingRevision, Protocol: command.Protocol, UpstreamModel: command.UpstreamModel,
		MaxRequestBytes: command.MaxRequestBytes, MaxOutputTokens: command.MaxOutputTokens,
		MaxRequestsPerMinute:        command.MaxRequestsPerMinute,
		MaxConcurrentInvocations:    command.MaxConcurrentInvocations,
		MaxInvocationDurationMillis: command.MaxInvocationDurationMillis, Status: "published",
		Revision: command.ExpectedRevision + 1,
	}
	if command.ExpectedRevision < 0 || command.ExpectedRevision == math.MaxInt64 || route.Validate() != nil {
		return domain.RouteDefinition{}, false, domain.ErrConfigurationInvalid
	}
	mutation, err := domain.NewRouteConfigurationMutation(principal, command.MutationID, route, command.ExpectedRevision)
	if err != nil {
		return domain.RouteDefinition{}, false, domain.ErrForbidden
	}
	now := clock.Now().UTC()
	if now.IsZero() {
		return domain.RouteDefinition{}, false, domain.ErrConfigurationUnavailable
	}
	replayed, err := capabilities.PublishRoute(ctx, route, command.ExpectedRevision, mutation, now)
	if err != nil {
		return domain.RouteDefinition{}, false, err
	}
	return route, replayed, nil
}

type RevokeConnectionCommand struct {
	MutationID         string
	ConnectionKey      string
	ConnectionRevision string
	ExpectedRevision   int64
}

func RevokeConnection(
	ctx context.Context,
	capabilities RevokeConnectionCapabilities,
	clock Clock,
	principal domain.ManagementPrincipal,
	command RevokeConnectionCommand,
) (int64, bool, error) {
	command.MutationID = strings.TrimSpace(command.MutationID)
	command.ConnectionKey = strings.TrimSpace(command.ConnectionKey)
	command.ConnectionRevision = strings.TrimSpace(command.ConnectionRevision)
	if ctx == nil || capabilities == nil || clock == nil ||
		principal.Validate(domain.CapabilityConnectionManage) != nil ||
		!domain.ValidConfigurationIdentifier(command.ConnectionKey) ||
		!domain.ValidConfigurationIdentifier(command.ConnectionRevision) ||
		command.ExpectedRevision < 1 || command.ExpectedRevision == math.MaxInt64 {
		return 0, false, domain.ErrForbidden
	}
	mutation, err := domain.NewConnectionRevokeMutation(
		principal, command.MutationID, command.ConnectionKey, command.ConnectionRevision, command.ExpectedRevision,
	)
	if err != nil {
		return 0, false, domain.ErrForbidden
	}
	now := clock.Now().UTC()
	if now.IsZero() {
		return 0, false, domain.ErrConfigurationUnavailable
	}
	replayed, err := capabilities.RevokeConnectionRevision(
		ctx, principal.TenantID, command.ConnectionKey, command.ConnectionRevision,
		command.ExpectedRevision, mutation, now,
	)
	if err != nil {
		return 0, false, err
	}
	return command.ExpectedRevision + 1, replayed, nil
}

type DisableRouteCommand struct {
	MutationID            string
	RouteKey              string
	DisabledRouteRevision string
	ExpectedRevision      int64
}

func DisableRoute(
	ctx context.Context,
	capabilities DisableRouteCapabilities,
	clock Clock,
	principal domain.ManagementPrincipal,
	command DisableRouteCommand,
) (int64, bool, error) {
	command.MutationID = strings.TrimSpace(command.MutationID)
	command.RouteKey = strings.TrimSpace(command.RouteKey)
	command.DisabledRouteRevision = strings.TrimSpace(command.DisabledRouteRevision)
	if ctx == nil || capabilities == nil || clock == nil || principal.Validate(domain.CapabilityRouteManage) != nil ||
		!domain.ValidConfigurationIdentifier(command.RouteKey) ||
		!domain.ValidConfigurationIdentifier(command.DisabledRouteRevision) ||
		command.ExpectedRevision < 1 || command.ExpectedRevision == math.MaxInt64 {
		return 0, false, domain.ErrForbidden
	}
	mutation, err := domain.NewRouteDisableMutation(
		principal, command.MutationID, command.RouteKey,
		command.DisabledRouteRevision, command.ExpectedRevision,
	)
	if err != nil {
		return 0, false, domain.ErrForbidden
	}
	now := clock.Now().UTC()
	if now.IsZero() {
		return 0, false, domain.ErrConfigurationUnavailable
	}
	replayed, err := capabilities.DisableRoute(
		ctx, principal.TenantID, command.RouteKey, command.DisabledRouteRevision,
		command.ExpectedRevision, mutation, now,
	)
	if err != nil {
		return 0, false, err
	}
	return command.ExpectedRevision + 1, replayed, nil
}
