package modelgateway

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/domainry/domainry-orm/query"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	"github.com/domainry/praxis-llm-gateway/internal/security/netpolicy"
)

const (
	providerConnectionActive  = "active"
	providerConnectionRevoked = "revoked"
	pricingRevisionPublished  = "published"
	pricingRevisionRetired    = "retired"
	modelRoutePublished       = "published"
	modelRouteDisabled        = "disabled"
)

type SQLRouteResolver struct {
	database *sql.DB
	renderer query.Renderer
}

func NewSQLRouteResolver(database *sql.DB, renderer query.Renderer) (*SQLRouteResolver, error) {
	if database == nil || renderer == nil {
		return nil, errors.New("SQL route resolver dependencies are required")
	}
	return &SQLRouteResolver{database: database, renderer: renderer}, nil
}

func (resolver *SQLRouteResolver) Resolve(ctx context.Context, principal domain.RuntimePrincipal, routeKey, routeRevision string) (domain.RouteDecision, error) {
	routeKey = strings.TrimSpace(routeKey)
	routeRevision = strings.TrimSpace(routeRevision)
	if resolver == nil || resolver.database == nil || resolver.renderer == nil || ctx == nil {
		return domain.RouteDecision{}, domain.ErrRouteUnavailable
	}
	if principal.ValidateInvoke() != nil {
		return domain.RouteDecision{}, domain.ErrForbidden
	}
	if !domain.ValidConfigurationIdentifier(routeKey) || !domain.ValidConfigurationIdentifier(routeRevision) {
		return domain.RouteDecision{}, domain.ErrRouteUnavailable
	}
	statement, arguments, err := buildRouteResolutionQuery(resolver.renderer, principal.TenantID, routeKey, routeRevision)
	if err != nil {
		return domain.RouteDecision{}, domain.ErrRouteUnavailable
	}
	var route domain.RouteDecision
	var protocol string
	err = resolver.database.QueryRowContext(ctx, statement, arguments...).Scan(
		&route.TenantID,
		&route.RouteKey,
		&route.RouteRevision,
		&route.ConnectionKey,
		&route.ConnectionRevision,
		&route.Provider,
		&route.Pricing.PricingRevision,
		&route.Pricing.Currency,
		&route.Pricing.InputProviderMicrosPerMillion,
		&route.Pricing.OutputProviderMicrosPerMillion,
		&route.Pricing.CacheReadProviderMicrosPerMillion,
		&route.Pricing.CacheWriteProviderMicrosPerMillion,
		&route.Pricing.InputCreditUnitsPerMillion,
		&route.Pricing.OutputCreditUnitsPerMillion,
		&route.Pricing.CacheReadCreditUnitsPerMillion,
		&route.Pricing.CacheWriteCreditUnitsPerMillion,
		&protocol,
		&route.Upstream,
		&route.UpstreamModel,
		&route.CredentialSecretID,
		&route.CredentialGrantID,
		&route.CredentialPurpose,
		&route.AuthScheme,
		&route.AuthHeaderName,
		&route.MaxRequestBytes,
		&route.MaxOutputTokens,
		&route.MaxRequestsPerMinute,
		&route.MaxConcurrentInvocations,
		&route.MaxInvocationDurationMillis,
		&route.Status,
	)
	if err != nil {
		return domain.RouteDecision{}, domain.ErrRouteUnavailable
	}
	route.Protocol = domain.Protocol(protocol)
	route.AllowedMethods = []string{"POST"}
	route.AllowedPathPrefixes = []string{route.Protocol.ProviderPath()}
	if route.TenantID != principal.TenantID || route.RouteKey != routeKey || route.RouteRevision != routeRevision || route.Validate() != nil ||
		!domain.ValidConfigurationIdentifier(route.Provider) {
		return domain.RouteDecision{}, domain.ErrRouteUnavailable
	}
	if _, err := netpolicy.ParseHTTPSOrigin(route.Upstream); err != nil {
		return domain.RouteDecision{}, domain.ErrRouteUnavailable
	}
	return route, nil
}

func buildRouteResolutionQuery(renderer query.Renderer, tenantID, routeKey, routeRevision string) (string, []any, error) {
	return query.NewSelectBuilder(renderer, modelRouteTable).
		Alias("r").
		Projections(
			qualifiedProjection("r", "tenant_id"),
			qualifiedProjection("r", "route_key"),
			qualifiedProjection("r", "route_revision"),
			qualifiedProjection("c", "connection_key"),
			qualifiedProjection("c", "connection_revision"),
			qualifiedProjection("c", "provider"),
			qualifiedProjection("p", "pricing_revision"),
			qualifiedProjection("p", "currency"),
			qualifiedProjection("p", "input_provider_micros_per_million"),
			qualifiedProjection("p", "output_provider_micros_per_million"),
			qualifiedProjection("p", "cache_read_provider_micros_per_million"),
			qualifiedProjection("p", "cache_write_provider_micros_per_million"),
			qualifiedProjection("p", "input_credit_units_per_million"),
			qualifiedProjection("p", "output_credit_units_per_million"),
			qualifiedProjection("p", "cache_read_credit_units_per_million"),
			qualifiedProjection("p", "cache_write_credit_units_per_million"),
			qualifiedProjection("r", "protocol"),
			qualifiedProjection("c", "upstream_origin"),
			qualifiedProjection("r", "upstream_model"),
			qualifiedProjection("c", "credential_secret_id"),
			qualifiedProjection("c", "credential_grant_id"),
			qualifiedProjection("c", "credential_purpose"),
			qualifiedProjection("c", "auth_scheme"),
			qualifiedProjection("c", "auth_header_name"),
			qualifiedProjection("r", "max_request_bytes"),
			qualifiedProjection("r", "max_output_tokens"),
			qualifiedProjection("r", "max_requests_per_minute"),
			qualifiedProjection("r", "max_concurrent_invocations"),
			qualifiedProjection("r", "max_invocation_duration_ms"),
			qualifiedProjection("r", "status"),
		).
		Join(
			query.InnerJoin(modelProviderConnectionTable, "c", query.And(
				query.EqualExpressions(query.QualifiedColumn("c", "tenant_id"), query.QualifiedColumn("r", "tenant_id")),
				query.EqualExpressions(query.QualifiedColumn("c", "connection_key"), query.QualifiedColumn("r", "connection_key")),
				query.EqualExpressions(query.QualifiedColumn("c", "connection_revision"), query.QualifiedColumn("r", "connection_revision")),
			)),
			query.InnerJoin(modelPricingRevisionTable, "p", query.And(
				query.EqualExpressions(query.QualifiedColumn("p", "tenant_id"), query.QualifiedColumn("r", "tenant_id")),
				query.EqualExpressions(query.QualifiedColumn("p", "pricing_revision"), query.QualifiedColumn("r", "pricing_revision")),
			)),
		).
		Where(query.And(
			query.EqualValue(query.QualifiedColumn("r", "tenant_id"), tenantID),
			query.EqualValue(query.QualifiedColumn("r", "route_key"), routeKey),
			query.EqualValue(query.QualifiedColumn("r", "route_revision"), routeRevision),
			query.EqualValue(query.QualifiedColumn("r", "status"), modelRoutePublished),
			query.EqualValue(query.QualifiedColumn("c", "status"), providerConnectionActive),
			query.EqualValue(query.QualifiedColumn("p", "status"), pricingRevisionPublished),
		)).
		Build()
}

func qualifiedProjection(alias, column string) query.Projection {
	return query.Project(query.QualifiedColumn(alias, column))
}
