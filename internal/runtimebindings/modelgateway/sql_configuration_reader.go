package modelgateway

import (
	"context"
	"database/sql"
	"errors"

	"github.com/domainry/domainry-orm/query"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
)

type SQLConfigurationReader struct {
	database *sql.DB
	renderer query.Renderer
}

func NewSQLConfigurationReader(database *sql.DB, renderer query.Renderer) (*SQLConfigurationReader, error) {
	if database == nil || renderer == nil {
		return nil, errors.New("SQL configuration reader dependencies are required")
	}
	return &SQLConfigurationReader{database: database, renderer: renderer}, nil
}

func (reader *SQLConfigurationReader) ListConnectionRevisions(
	ctx context.Context,
	tenantID string,
	after handlers.ConnectionRevisionCursor,
	limit int,
) ([]domain.ProviderConnectionRevision, error) {
	if reader == nil || reader.database == nil || reader.renderer == nil || ctx == nil ||
		!validConnectionRevisionPage(tenantID, after, limit) {
		return nil, domain.ErrConfigurationUnavailable
	}
	statement, arguments, err := buildConnectionRevisionListQuery(reader.renderer, tenantID, after, limit)
	if err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	rows, err := reader.database.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	defer rows.Close()
	items := make([]domain.ProviderConnectionRevision, 0)
	for rows.Next() {
		var item domain.ProviderConnectionRevision
		if err := rows.Scan(
			&item.TenantID, &item.ConnectionKey, &item.ConnectionRevision, &item.Provider, &item.Upstream,
			&item.CredentialSecretID, &item.CredentialGrantID, &item.CredentialPurpose,
			&item.AuthScheme, &item.AuthHeaderName, &item.Status, &item.Revision,
		); err != nil {
			return nil, domain.ErrConfigurationUnavailable
		}
		if item.Validate() != nil || item.TenantID != tenantID {
			return nil, domain.ErrConfigurationUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	return items, nil
}

func (reader *SQLConfigurationReader) ListPricingRevisions(
	ctx context.Context,
	tenantID string,
	after handlers.PricingRevisionCursor,
	limit int,
) ([]domain.PricingRevisionRecord, error) {
	if reader == nil || reader.database == nil || reader.renderer == nil || ctx == nil ||
		!validPricingRevisionPage(tenantID, after, limit) {
		return nil, domain.ErrConfigurationUnavailable
	}
	statement, arguments, err := buildPricingRevisionListQuery(reader.renderer, tenantID, after, limit)
	if err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	rows, err := reader.database.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	defer rows.Close()
	items := make([]domain.PricingRevisionRecord, 0)
	for rows.Next() {
		var item domain.PricingRevisionRecord
		if err := rows.Scan(
			&item.TenantID, &item.Pricing.PricingRevision, &item.Pricing.Currency,
			&item.Pricing.InputProviderMicrosPerMillion, &item.Pricing.OutputProviderMicrosPerMillion,
			&item.Pricing.CacheReadProviderMicrosPerMillion, &item.Pricing.CacheWriteProviderMicrosPerMillion,
			&item.Pricing.InputCreditUnitsPerMillion, &item.Pricing.OutputCreditUnitsPerMillion,
			&item.Pricing.CacheReadCreditUnitsPerMillion, &item.Pricing.CacheWriteCreditUnitsPerMillion,
			&item.Status, &item.Revision,
		); err != nil {
			return nil, domain.ErrConfigurationUnavailable
		}
		if item.Validate() != nil || item.TenantID != tenantID {
			return nil, domain.ErrConfigurationUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	return items, nil
}

func (reader *SQLConfigurationReader) ListRoutes(
	ctx context.Context,
	tenantID string,
	after handlers.RouteCursor,
	limit int,
) ([]domain.RouteDefinition, error) {
	if reader == nil || reader.database == nil || reader.renderer == nil || ctx == nil ||
		!validRoutePage(tenantID, after, limit) {
		return nil, domain.ErrConfigurationUnavailable
	}
	statement, arguments, err := buildRouteListQuery(reader.renderer, tenantID, after, limit)
	if err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	rows, err := reader.database.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	defer rows.Close()
	items := make([]domain.RouteDefinition, 0)
	for rows.Next() {
		var item domain.RouteDefinition
		var protocol string
		if err := rows.Scan(
			&item.TenantID, &item.RouteKey, &item.RouteRevision, &item.ConnectionKey,
			&item.ConnectionRevision, &item.PricingRevision, &protocol, &item.UpstreamModel,
			&item.MaxRequestBytes, &item.MaxOutputTokens, &item.MaxRequestsPerMinute,
			&item.MaxConcurrentInvocations, &item.MaxInvocationDurationMillis, &item.Status, &item.Revision,
		); err != nil {
			return nil, domain.ErrConfigurationUnavailable
		}
		item.Protocol = domain.Protocol(protocol)
		if item.Validate() != nil || item.TenantID != tenantID {
			return nil, domain.ErrConfigurationUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	return items, nil
}

func (reader *SQLConfigurationReader) ListPublishedCatalogRoutes(
	ctx context.Context,
	tenantID string,
	after handlers.RouteCursor,
	limit int,
) ([]domain.CatalogRoute, error) {
	if reader == nil || reader.database == nil || reader.renderer == nil || ctx == nil ||
		!validRoutePage(tenantID, after, limit) {
		return nil, domain.ErrConfigurationUnavailable
	}
	statement, arguments, err := buildPublishedCatalogListQuery(reader.renderer, tenantID, after, limit)
	if err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	rows, err := reader.database.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	defer rows.Close()
	items := make([]domain.CatalogRoute, 0)
	for rows.Next() {
		var item domain.CatalogRoute
		var protocol string
		if err := rows.Scan(
			&item.TenantID, &item.RouteKey, &item.RouteRevision, &protocol,
			&item.Model, &item.MaxOutputTokens,
		); err != nil {
			return nil, domain.ErrConfigurationUnavailable
		}
		item.Protocol = domain.Protocol(protocol)
		if item.Validate() != nil || item.TenantID != tenantID {
			return nil, domain.ErrConfigurationUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrConfigurationUnavailable
	}
	return items, nil
}

func buildConnectionRevisionListQuery(
	renderer query.Renderer,
	tenantID string,
	after handlers.ConnectionRevisionCursor,
	limit int,
) (string, []any, error) {
	predicates := []query.Predicate{query.Equal("tenant_id", tenantID)}
	if after.ConnectionKey != "" {
		predicates = append(predicates, query.Or(
			query.GreaterThan("connection_key", after.ConnectionKey),
			query.And(
				query.Equal("connection_key", after.ConnectionKey),
				query.GreaterThan("connection_revision", after.ConnectionRevision),
			),
		))
	}
	return query.NewSelectBuilder(renderer, modelProviderConnectionTable).
		Columns(
			"tenant_id", "connection_key", "connection_revision", "provider", "upstream_origin",
			"credential_secret_id", "credential_grant_id", "credential_purpose", "auth_scheme",
			"auth_header_name", "status", "revision",
		).
		Where(query.And(predicates...)).
		OrderBy(query.Ascending("connection_key"), query.Ascending("connection_revision")).
		Limit(limit).
		Build()
}

func buildPricingRevisionListQuery(
	renderer query.Renderer,
	tenantID string,
	after handlers.PricingRevisionCursor,
	limit int,
) (string, []any, error) {
	predicates := []query.Predicate{query.Equal("tenant_id", tenantID)}
	if after.PricingRevision != "" {
		predicates = append(predicates, query.GreaterThan("pricing_revision", after.PricingRevision))
	}
	return query.NewSelectBuilder(renderer, modelPricingRevisionTable).
		Columns(
			"tenant_id", "pricing_revision", "currency", "input_provider_micros_per_million",
			"output_provider_micros_per_million", "cache_read_provider_micros_per_million",
			"cache_write_provider_micros_per_million", "input_credit_units_per_million",
			"output_credit_units_per_million", "cache_read_credit_units_per_million",
			"cache_write_credit_units_per_million", "status", "revision",
		).
		Where(query.And(predicates...)).
		OrderBy(query.Ascending("pricing_revision")).
		Limit(limit).
		Build()
}

func buildRouteListQuery(
	renderer query.Renderer,
	tenantID string,
	after handlers.RouteCursor,
	limit int,
) (string, []any, error) {
	predicates := []query.Predicate{query.Equal("tenant_id", tenantID)}
	if after.RouteKey != "" {
		predicates = append(predicates, query.GreaterThan("route_key", after.RouteKey))
	}
	return query.NewSelectBuilder(renderer, modelRouteTable).
		Columns(
			"tenant_id", "route_key", "route_revision", "connection_key", "connection_revision",
			"pricing_revision", "protocol", "upstream_model", "max_request_bytes", "max_output_tokens",
			"max_requests_per_minute", "max_concurrent_invocations", "max_invocation_duration_ms", "status", "revision",
		).
		Where(query.And(predicates...)).
		OrderBy(query.Ascending("route_key")).
		Limit(limit).
		Build()
}

func buildPublishedCatalogListQuery(
	renderer query.Renderer,
	tenantID string,
	after handlers.RouteCursor,
	limit int,
) (string, []any, error) {
	predicates := []query.Predicate{
		query.Equal("tenant_id", tenantID),
		query.Equal("status", "published"),
	}
	if after.RouteKey != "" {
		predicates = append(predicates, query.GreaterThan("route_key", after.RouteKey))
	}
	return query.NewSelectBuilder(renderer, modelRouteTable).
		Columns(
			"tenant_id", "route_key", "route_revision", "protocol", "upstream_model",
			"max_output_tokens",
		).
		Where(query.And(predicates...)).
		OrderBy(query.Ascending("route_key")).
		Limit(limit).
		Build()
}

func validConnectionRevisionPage(tenantID string, after handlers.ConnectionRevisionCursor, limit int) bool {
	if !domain.ValidConfigurationIdentifier(tenantID) || limit < 1 || limit > handlers.MaximumConfigurationPageSize+1 {
		return false
	}
	if after.ConnectionKey == "" && after.ConnectionRevision == "" {
		return true
	}
	return domain.ValidConfigurationIdentifier(after.ConnectionKey) &&
		domain.ValidConfigurationIdentifier(after.ConnectionRevision)
}

func validPricingRevisionPage(tenantID string, after handlers.PricingRevisionCursor, limit int) bool {
	return domain.ValidConfigurationIdentifier(tenantID) && limit >= 1 &&
		limit <= handlers.MaximumConfigurationPageSize+1 &&
		(after.PricingRevision == "" || domain.ValidConfigurationIdentifier(after.PricingRevision))
}

func validRoutePage(tenantID string, after handlers.RouteCursor, limit int) bool {
	return domain.ValidConfigurationIdentifier(tenantID) && limit >= 1 &&
		limit <= handlers.MaximumConfigurationPageSize+1 &&
		(after.RouteKey == "" || domain.ValidConfigurationIdentifier(after.RouteKey))
}

var (
	_ handlers.ListConnectionRevisionsCapabilities = (*SQLConfigurationReader)(nil)
	_ handlers.ListPricingRevisionsCapabilities    = (*SQLConfigurationReader)(nil)
	_ handlers.ListRoutesCapabilities              = (*SQLConfigurationReader)(nil)
	_ handlers.ListCatalogCapabilities             = (*SQLConfigurationReader)(nil)
)
