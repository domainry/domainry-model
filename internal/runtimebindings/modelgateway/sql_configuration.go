package modelgateway

import (
	"context"
	"database/sql"
	"errors"
	"time"

	ormdriver "github.com/domainry/domainry-orm/driver"
	"github.com/domainry/domainry-orm/query"
	"github.com/domainry/domainry-orm/sqlhost"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
	"github.com/domainry/praxis-llm-gateway/internal/security/netpolicy"
)

type SQLConfigurationWriter struct {
	database *sql.DB
	profile  ormdriver.Profile
	renderer query.Renderer
}

func NewSQLConfigurationWriter(database *sql.DB, profile ormdriver.Profile, renderer query.Renderer) (*SQLConfigurationWriter, error) {
	if database == nil || profile == nil || renderer == nil {
		return nil, errors.New("SQL configuration writer dependencies are required")
	}
	return &SQLConfigurationWriter{database: database, profile: profile, renderer: renderer}, nil
}

func (writer *SQLConfigurationWriter) PublishConnectionRevision(
	ctx context.Context,
	connection domain.ProviderConnectionRevision,
	mutation domain.ConfigurationMutation,
	now time.Time,
) (bool, error) {
	if writer == nil || writer.database == nil || writer.profile == nil || writer.renderer == nil ||
		ctx == nil || connection.Validate() != nil || connection.Status != providerConnectionActive ||
		mutation.Validate(connection.TenantID, domain.CapabilityConnectionManage, domain.OperationConnectionPublish) != nil ||
		mutation.CommandDigest != domain.ConfigurationMutationFingerprint(
			mutation.Principal, domain.ConnectionConfigurationFingerprint(connection),
		) || now.IsZero() {
		return false, domain.ErrConfigurationInvalid
	}
	if _, err := netpolicy.ParseHTTPSOrigin(connection.Upstream); err != nil {
		return false, domain.ErrConfigurationInvalid
	}
	transaction, err := writer.profile.BeginWrite(ctx, writer.database)
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	defer transaction.Rollback(ctx)
	receiptReplay, err := configurationReceiptReplay(ctx, transaction, writer.renderer, mutation)
	if err != nil {
		return false, err
	}
	if receiptReplay {
		if err := transaction.Commit(ctx); err != nil {
			return false, domain.ErrConfigurationUnavailable
		}
		return true, nil
	}
	statement, arguments, err := query.NewInsertBuilder(writer.renderer, modelProviderConnectionTable).
		Columns(
			"tenant_id", "connection_key", "connection_revision", "provider", "upstream_origin",
			"credential_secret_id", "credential_grant_id", "credential_purpose", "auth_scheme",
			"auth_header_name", "status", "created_at_ms",
		).
		Values(
			connection.TenantID, connection.ConnectionKey, connection.ConnectionRevision,
			connection.Provider, connection.Upstream, connection.CredentialSecretID,
			connection.CredentialGrantID, connection.CredentialPurpose, connection.AuthScheme,
			connection.AuthHeaderName, connection.Status, now.UTC().UnixMilli(),
		).
		OnConflictDoNothing("tenant_id", "connection_key", "connection_revision").
		Build()
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	result, err := transaction.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return false, classifyConfigurationError(writer.profile, err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	replayed := inserted == 0
	if inserted != 0 && inserted != 1 {
		return false, domain.ErrConfigurationConflict
	}
	if replayed {
		stored, loadErr := loadConnectionRevision(ctx, transaction, writer.renderer, connection.TenantID, connection.ConnectionKey, connection.ConnectionRevision)
		if loadErr != nil || stored != connection {
			return false, domain.ErrConfigurationConflict
		}
	}
	if err := persistConfigurationMutation(
		ctx, transaction, writer.profile, writer.renderer, mutation, connectionAuditEvent(connection, mutation, now), now,
	); err != nil {
		return false, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	return replayed, nil
}

func (writer *SQLConfigurationWriter) PublishPricingRevision(
	ctx context.Context,
	pricing domain.PricingRevisionRecord,
	mutation domain.ConfigurationMutation,
	now time.Time,
) (bool, error) {
	if writer == nil || writer.database == nil || writer.profile == nil || writer.renderer == nil ||
		ctx == nil || pricing.Validate() != nil || pricing.Status != pricingRevisionPublished ||
		mutation.Validate(pricing.TenantID, domain.CapabilityPricingManage, domain.OperationPricingPublish) != nil ||
		mutation.CommandDigest != domain.ConfigurationMutationFingerprint(
			mutation.Principal, domain.PricingConfigurationFingerprint(pricing),
		) || now.IsZero() {
		return false, domain.ErrConfigurationInvalid
	}
	transaction, err := writer.profile.BeginWrite(ctx, writer.database)
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	defer transaction.Rollback(ctx)
	receiptReplay, err := configurationReceiptReplay(ctx, transaction, writer.renderer, mutation)
	if err != nil {
		return false, err
	}
	if receiptReplay {
		if err := transaction.Commit(ctx); err != nil {
			return false, domain.ErrConfigurationUnavailable
		}
		return true, nil
	}
	value := pricing.Pricing
	statement, arguments, err := query.NewInsertBuilder(writer.renderer, modelPricingRevisionTable).
		Columns(
			"tenant_id", "pricing_revision", "currency", "input_provider_micros_per_million",
			"output_provider_micros_per_million", "cache_read_provider_micros_per_million",
			"cache_write_provider_micros_per_million", "input_credit_units_per_million",
			"output_credit_units_per_million", "cache_read_credit_units_per_million",
			"cache_write_credit_units_per_million", "status", "created_at_ms",
		).
		Values(
			pricing.TenantID, value.PricingRevision, value.Currency,
			value.InputProviderMicrosPerMillion, value.OutputProviderMicrosPerMillion,
			value.CacheReadProviderMicrosPerMillion, value.CacheWriteProviderMicrosPerMillion,
			value.InputCreditUnitsPerMillion, value.OutputCreditUnitsPerMillion,
			value.CacheReadCreditUnitsPerMillion, value.CacheWriteCreditUnitsPerMillion,
			pricing.Status, now.UTC().UnixMilli(),
		).
		OnConflictDoNothing("tenant_id", "pricing_revision").
		Build()
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	result, err := transaction.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return false, classifyConfigurationError(writer.profile, err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	replayed := inserted == 0
	if inserted != 0 && inserted != 1 {
		return false, domain.ErrConfigurationConflict
	}
	if replayed {
		stored, loadErr := loadPricingRevision(ctx, transaction, writer.renderer, pricing.TenantID, value.PricingRevision)
		if loadErr != nil || stored != pricing {
			return false, domain.ErrConfigurationConflict
		}
	}
	if err := persistConfigurationMutation(
		ctx, transaction, writer.profile, writer.renderer, mutation, pricingAuditEvent(pricing, mutation, now), now,
	); err != nil {
		return false, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	return replayed, nil
}

func (writer *SQLConfigurationWriter) RetirePricingRevision(
	ctx context.Context,
	tenantID, pricingRevision string,
	mutation domain.ConfigurationMutation,
	now time.Time,
) (bool, error) {
	if writer == nil || writer.database == nil || writer.profile == nil || writer.renderer == nil || ctx == nil ||
		!domain.ValidConfigurationIdentifier(tenantID) || !domain.ValidConfigurationIdentifier(pricingRevision) ||
		now.IsZero() ||
		mutation.Validate(tenantID, domain.CapabilityPricingManage, domain.OperationPricingRetire) != nil ||
		mutation.CommandDigest != domain.ConfigurationMutationFingerprint(
			mutation.Principal, domain.PricingRetireFingerprint(tenantID, pricingRevision),
		) {
		return false, domain.ErrConfigurationInvalid
	}
	transaction, err := writer.profile.BeginWrite(ctx, writer.database)
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	defer transaction.Rollback(ctx)
	receiptReplay, err := configurationReceiptReplay(ctx, transaction, writer.renderer, mutation)
	if err != nil {
		return false, err
	}
	if receiptReplay {
		if err := transaction.Commit(ctx); err != nil {
			return false, domain.ErrConfigurationUnavailable
		}
		return true, nil
	}
	pricing, err := loadPricingRevisionForUpdate(
		ctx, transaction, writer.profile, writer.renderer, tenantID, pricingRevision,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, domain.ErrConfigurationConflict
		}
		return false, domain.ErrConfigurationUnavailable
	}
	noChange := pricing.Status == pricingRevisionRetired
	if !noChange {
		if pricing.Status != pricingRevisionPublished {
			return false, domain.ErrConfigurationConflict
		}
		statement, arguments, buildErr := query.NewUpdateBuilder(writer.renderer, modelPricingRevisionTable).
			Set("status", pricingRevisionRetired).
			Where(query.And(
				query.Equal("tenant_id", tenantID), query.Equal("pricing_revision", pricingRevision),
				query.Equal("status", pricingRevisionPublished),
			)).
			Build()
		if buildErr != nil {
			return false, domain.ErrConfigurationUnavailable
		}
		result, updateErr := transaction.ExecContext(ctx, statement, arguments...)
		if updateErr != nil {
			return false, classifyConfigurationError(writer.profile, updateErr)
		}
		changed, rowsErr := result.RowsAffected()
		if rowsErr != nil || changed != 1 {
			return false, domain.ErrConfigurationConflict
		}
		pricing.Status = pricingRevisionRetired
	}
	if err := persistConfigurationMutation(
		ctx, transaction, writer.profile, writer.renderer, mutation, pricingAuditEvent(pricing, mutation, now), now,
	); err != nil {
		return false, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	return noChange, nil
}

func (writer *SQLConfigurationWriter) PublishRoute(
	ctx context.Context,
	route domain.RouteDefinition,
	expectedRevision string,
	mutation domain.ConfigurationMutation,
	now time.Time,
) (bool, error) {
	if writer == nil || writer.database == nil || writer.profile == nil || writer.renderer == nil ||
		ctx == nil || route.Validate() != nil || route.Status != modelRoutePublished || now.IsZero() ||
		expectedRevision != "" && !domain.ValidConfigurationIdentifier(expectedRevision) ||
		mutation.Validate(route.TenantID, domain.CapabilityRouteManage, domain.OperationRoutePublish) != nil ||
		mutation.CommandDigest != domain.ConfigurationMutationFingerprint(
			mutation.Principal, domain.RouteConfigurationFingerprint(route, expectedRevision),
		) {
		return false, domain.ErrConfigurationInvalid
	}
	transaction, err := writer.profile.BeginWrite(ctx, writer.database)
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	defer transaction.Rollback(ctx)
	receiptReplay, err := configurationReceiptReplay(ctx, transaction, writer.renderer, mutation)
	if err != nil {
		return false, err
	}
	if receiptReplay {
		if err := transaction.Commit(ctx); err != nil {
			return false, domain.ErrConfigurationUnavailable
		}
		return true, nil
	}
	if err := routeDependenciesAvailable(ctx, transaction, writer.renderer, route); err != nil {
		return false, err
	}
	current, loadErr := loadRouteDefinitionForUpdate(ctx, transaction, writer.profile, writer.renderer, route.TenantID, route.RouteKey)
	switch {
	case errors.Is(loadErr, domain.ErrConfigurationUnavailable):
		return false, loadErr
	case errors.Is(loadErr, sql.ErrNoRows):
		if expectedRevision != "" {
			return false, domain.ErrConfigurationConflict
		}
		inserted, insertErr := insertRouteDefinition(ctx, transaction, writer.renderer, route, now)
		if insertErr != nil {
			return false, classifyConfigurationError(writer.profile, insertErr)
		}
		if inserted != 1 {
			return false, domain.ErrConfigurationConflict
		}
	case loadErr != nil:
		return false, domain.ErrConfigurationUnavailable
	case expectedRevision == "" || current.RouteRevision != expectedRevision || route.RouteRevision == expectedRevision:
		return false, domain.ErrConfigurationConflict
	default:
		updated, updateErr := updateRouteDefinition(ctx, transaction, writer.renderer, route, expectedRevision, now)
		if updateErr != nil {
			return false, classifyConfigurationError(writer.profile, updateErr)
		}
		if updated != 1 {
			return false, domain.ErrConfigurationConflict
		}
	}
	if err := persistConfigurationMutation(
		ctx, transaction, writer.profile, writer.renderer, mutation, routeAuditEvent(route, mutation, now), now,
	); err != nil {
		return false, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	return false, nil
}

func (writer *SQLConfigurationWriter) RevokeConnectionRevision(
	ctx context.Context,
	tenantID, connectionKey, connectionRevision string,
	mutation domain.ConfigurationMutation,
	now time.Time,
) (bool, error) {
	if writer == nil || writer.database == nil || writer.profile == nil || writer.renderer == nil || ctx == nil ||
		!domain.ValidConfigurationIdentifier(tenantID) || !domain.ValidConfigurationIdentifier(connectionKey) ||
		!domain.ValidConfigurationIdentifier(connectionRevision) || now.IsZero() ||
		mutation.Validate(tenantID, domain.CapabilityConnectionManage, domain.OperationConnectionRevoke) != nil ||
		mutation.CommandDigest != domain.ConfigurationMutationFingerprint(
			mutation.Principal, domain.ConnectionRevokeFingerprint(tenantID, connectionKey, connectionRevision),
		) {
		return false, domain.ErrConfigurationInvalid
	}
	transaction, err := writer.profile.BeginWrite(ctx, writer.database)
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	defer transaction.Rollback(ctx)
	receiptReplay, err := configurationReceiptReplay(ctx, transaction, writer.renderer, mutation)
	if err != nil {
		return false, err
	}
	if receiptReplay {
		if err := transaction.Commit(ctx); err != nil {
			return false, domain.ErrConfigurationUnavailable
		}
		return true, nil
	}
	connection, err := loadConnectionRevisionForUpdate(
		ctx, transaction, writer.profile, writer.renderer, tenantID, connectionKey, connectionRevision,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, domain.ErrConfigurationConflict
		}
		return false, domain.ErrConfigurationUnavailable
	}
	noChange := connection.Status == providerConnectionRevoked
	if !noChange {
		statement, arguments, buildErr := query.NewUpdateBuilder(writer.renderer, modelProviderConnectionTable).
			Set("status", providerConnectionRevoked).
			Where(query.And(
				query.Equal("tenant_id", tenantID), query.Equal("connection_key", connectionKey),
				query.Equal("connection_revision", connectionRevision),
				query.Equal("status", providerConnectionActive),
			)).
			Build()
		if buildErr != nil {
			return false, domain.ErrConfigurationUnavailable
		}
		result, updateErr := transaction.ExecContext(ctx, statement, arguments...)
		if updateErr != nil {
			return false, classifyConfigurationError(writer.profile, updateErr)
		}
		changed, rowsErr := result.RowsAffected()
		if rowsErr != nil || changed != 1 {
			return false, domain.ErrConfigurationConflict
		}
		connection.Status = providerConnectionRevoked
	}
	if err := persistConfigurationMutation(
		ctx, transaction, writer.profile, writer.renderer, mutation, connectionAuditEvent(connection, mutation, now), now,
	); err != nil {
		return false, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	return noChange, nil
}

func (writer *SQLConfigurationWriter) DisableRoute(
	ctx context.Context,
	tenantID, routeKey, expectedRevision, disabledRevision string,
	mutation domain.ConfigurationMutation,
	now time.Time,
) (bool, error) {
	if writer == nil || writer.database == nil || writer.profile == nil || writer.renderer == nil || ctx == nil ||
		!domain.ValidConfigurationIdentifier(tenantID) || !domain.ValidConfigurationIdentifier(routeKey) ||
		!domain.ValidConfigurationIdentifier(expectedRevision) || !domain.ValidConfigurationIdentifier(disabledRevision) ||
		expectedRevision == disabledRevision || now.IsZero() ||
		mutation.Validate(tenantID, domain.CapabilityRouteManage, domain.OperationRouteDisable) != nil ||
		mutation.CommandDigest != domain.ConfigurationMutationFingerprint(
			mutation.Principal, domain.RouteDisableFingerprint(tenantID, routeKey, expectedRevision, disabledRevision),
		) {
		return false, domain.ErrConfigurationInvalid
	}
	transaction, err := writer.profile.BeginWrite(ctx, writer.database)
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	defer transaction.Rollback(ctx)
	receiptReplay, err := configurationReceiptReplay(ctx, transaction, writer.renderer, mutation)
	if err != nil {
		return false, err
	}
	if receiptReplay {
		if err := transaction.Commit(ctx); err != nil {
			return false, domain.ErrConfigurationUnavailable
		}
		return true, nil
	}
	route, err := loadRouteDefinitionForUpdate(
		ctx, transaction, writer.profile, writer.renderer, tenantID, routeKey,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, domain.ErrConfigurationConflict
		}
		return false, domain.ErrConfigurationUnavailable
	}
	noChange := route.Status == modelRouteDisabled && route.RouteRevision == disabledRevision
	if !noChange {
		if route.Status != modelRoutePublished || route.RouteRevision != expectedRevision {
			return false, domain.ErrConfigurationConflict
		}
		statement, arguments, buildErr := query.NewUpdateBuilder(writer.renderer, modelRouteTable).
			Set("route_revision", disabledRevision).
			Set("status", modelRouteDisabled).
			Set("updated_at_ms", now.UTC().UnixMilli()).
			Where(query.And(
				query.Equal("tenant_id", tenantID), query.Equal("route_key", routeKey),
				query.Equal("route_revision", expectedRevision), query.Equal("status", modelRoutePublished),
			)).
			Build()
		if buildErr != nil {
			return false, domain.ErrConfigurationUnavailable
		}
		result, updateErr := transaction.ExecContext(ctx, statement, arguments...)
		if updateErr != nil {
			return false, classifyConfigurationError(writer.profile, updateErr)
		}
		changed, rowsErr := result.RowsAffected()
		if rowsErr != nil || changed != 1 {
			return false, domain.ErrConfigurationConflict
		}
		route.RouteRevision = disabledRevision
		route.Status = modelRouteDisabled
	}
	if err := persistConfigurationMutation(
		ctx, transaction, writer.profile, writer.renderer, mutation, routeAuditEvent(route, mutation, now), now,
	); err != nil {
		return false, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	return noChange, nil
}

func loadConnectionRevision(
	ctx context.Context,
	database sqlhost.DBTX,
	renderer query.Renderer,
	tenantID, connectionKey, connectionRevision string,
) (domain.ProviderConnectionRevision, error) {
	statement, arguments, err := query.NewSelectBuilder(renderer, modelProviderConnectionTable).
		Columns(
			"tenant_id", "connection_key", "connection_revision", "provider", "upstream_origin",
			"credential_secret_id", "credential_grant_id", "credential_purpose", "auth_scheme",
			"auth_header_name", "status",
		).
		Where(query.And(
			query.Equal("tenant_id", tenantID), query.Equal("connection_key", connectionKey),
			query.Equal("connection_revision", connectionRevision),
		)).
		Build()
	if err != nil {
		return domain.ProviderConnectionRevision{}, domain.ErrConfigurationUnavailable
	}
	var value domain.ProviderConnectionRevision
	err = database.QueryRowContext(ctx, statement, arguments...).Scan(
		&value.TenantID, &value.ConnectionKey, &value.ConnectionRevision, &value.Provider, &value.Upstream,
		&value.CredentialSecretID, &value.CredentialGrantID, &value.CredentialPurpose,
		&value.AuthScheme, &value.AuthHeaderName, &value.Status,
	)
	if err != nil {
		return domain.ProviderConnectionRevision{}, err
	}
	if value.Validate() != nil || value.TenantID != tenantID || value.ConnectionKey != connectionKey || value.ConnectionRevision != connectionRevision {
		return domain.ProviderConnectionRevision{}, domain.ErrConfigurationConflict
	}
	return value, nil
}

func loadConnectionRevisionForUpdate(
	ctx context.Context,
	database sqlhost.DBTX,
	profile ormdriver.Profile,
	renderer query.Renderer,
	tenantID, connectionKey, connectionRevision string,
) (domain.ProviderConnectionRevision, error) {
	selector := query.NewSelectBuilder(renderer, modelProviderConnectionTable).
		Columns(
			"tenant_id", "connection_key", "connection_revision", "provider", "upstream_origin",
			"credential_secret_id", "credential_grant_id", "credential_purpose", "auth_scheme",
			"auth_header_name", "status",
		).
		Where(query.And(
			query.Equal("tenant_id", tenantID), query.Equal("connection_key", connectionKey),
			query.Equal("connection_revision", connectionRevision),
		))
	locked, err := profile.ApplyClaimLock(selector, false)
	if err != nil {
		return domain.ProviderConnectionRevision{}, domain.ErrConfigurationUnavailable
	}
	statement, arguments, err := locked.Build()
	if err != nil {
		return domain.ProviderConnectionRevision{}, domain.ErrConfigurationUnavailable
	}
	var value domain.ProviderConnectionRevision
	err = database.QueryRowContext(ctx, statement, arguments...).Scan(
		&value.TenantID, &value.ConnectionKey, &value.ConnectionRevision, &value.Provider, &value.Upstream,
		&value.CredentialSecretID, &value.CredentialGrantID, &value.CredentialPurpose,
		&value.AuthScheme, &value.AuthHeaderName, &value.Status,
	)
	if err != nil {
		return domain.ProviderConnectionRevision{}, err
	}
	if value.Validate() != nil || value.TenantID != tenantID || value.ConnectionKey != connectionKey ||
		value.ConnectionRevision != connectionRevision {
		return domain.ProviderConnectionRevision{}, domain.ErrConfigurationConflict
	}
	return value, nil
}

func loadPricingRevision(
	ctx context.Context,
	database sqlhost.DBTX,
	renderer query.Renderer,
	tenantID, pricingRevision string,
) (domain.PricingRevisionRecord, error) {
	statement, arguments, err := query.NewSelectBuilder(renderer, modelPricingRevisionTable).
		Columns(
			"tenant_id", "pricing_revision", "currency", "input_provider_micros_per_million",
			"output_provider_micros_per_million", "cache_read_provider_micros_per_million",
			"cache_write_provider_micros_per_million", "input_credit_units_per_million",
			"output_credit_units_per_million", "cache_read_credit_units_per_million",
			"cache_write_credit_units_per_million", "status",
		).
		Where(query.And(query.Equal("tenant_id", tenantID), query.Equal("pricing_revision", pricingRevision))).
		Build()
	if err != nil {
		return domain.PricingRevisionRecord{}, domain.ErrConfigurationUnavailable
	}
	var value domain.PricingRevisionRecord
	err = database.QueryRowContext(ctx, statement, arguments...).Scan(
		&value.TenantID, &value.Pricing.PricingRevision, &value.Pricing.Currency,
		&value.Pricing.InputProviderMicrosPerMillion, &value.Pricing.OutputProviderMicrosPerMillion,
		&value.Pricing.CacheReadProviderMicrosPerMillion, &value.Pricing.CacheWriteProviderMicrosPerMillion,
		&value.Pricing.InputCreditUnitsPerMillion, &value.Pricing.OutputCreditUnitsPerMillion,
		&value.Pricing.CacheReadCreditUnitsPerMillion, &value.Pricing.CacheWriteCreditUnitsPerMillion,
		&value.Status,
	)
	if err != nil {
		return domain.PricingRevisionRecord{}, err
	}
	if value.Validate() != nil || value.TenantID != tenantID || value.Pricing.PricingRevision != pricingRevision {
		return domain.PricingRevisionRecord{}, domain.ErrConfigurationConflict
	}
	return value, nil
}

func loadPricingRevisionForUpdate(
	ctx context.Context,
	database sqlhost.DBTX,
	profile ormdriver.Profile,
	renderer query.Renderer,
	tenantID, pricingRevision string,
) (domain.PricingRevisionRecord, error) {
	selector := query.NewSelectBuilder(renderer, modelPricingRevisionTable).
		Columns(
			"tenant_id", "pricing_revision", "currency", "input_provider_micros_per_million",
			"output_provider_micros_per_million", "cache_read_provider_micros_per_million",
			"cache_write_provider_micros_per_million", "input_credit_units_per_million",
			"output_credit_units_per_million", "cache_read_credit_units_per_million",
			"cache_write_credit_units_per_million", "status",
		).
		Where(query.And(query.Equal("tenant_id", tenantID), query.Equal("pricing_revision", pricingRevision)))
	locked, err := profile.ApplyClaimLock(selector, false)
	if err != nil {
		return domain.PricingRevisionRecord{}, domain.ErrConfigurationUnavailable
	}
	statement, arguments, err := locked.Build()
	if err != nil {
		return domain.PricingRevisionRecord{}, domain.ErrConfigurationUnavailable
	}
	var value domain.PricingRevisionRecord
	err = database.QueryRowContext(ctx, statement, arguments...).Scan(
		&value.TenantID, &value.Pricing.PricingRevision, &value.Pricing.Currency,
		&value.Pricing.InputProviderMicrosPerMillion, &value.Pricing.OutputProviderMicrosPerMillion,
		&value.Pricing.CacheReadProviderMicrosPerMillion, &value.Pricing.CacheWriteProviderMicrosPerMillion,
		&value.Pricing.InputCreditUnitsPerMillion, &value.Pricing.OutputCreditUnitsPerMillion,
		&value.Pricing.CacheReadCreditUnitsPerMillion, &value.Pricing.CacheWriteCreditUnitsPerMillion,
		&value.Status,
	)
	if err != nil {
		return domain.PricingRevisionRecord{}, err
	}
	if value.Validate() != nil || value.TenantID != tenantID || value.Pricing.PricingRevision != pricingRevision {
		return domain.PricingRevisionRecord{}, domain.ErrConfigurationConflict
	}
	return value, nil
}

func routeDependenciesAvailable(
	ctx context.Context,
	database sqlhost.DBTX,
	renderer query.Renderer,
	route domain.RouteDefinition,
) error {
	statement, arguments, err := query.NewSelectBuilder(renderer, modelProviderConnectionTable).
		Alias("c").
		Projections(
			qualifiedProjection("c", "connection_key"),
			qualifiedProjection("p", "pricing_revision"),
		).
		Join(query.InnerJoin(modelPricingRevisionTable, "p", query.EqualExpressions(
			query.QualifiedColumn("p", "tenant_id"), query.QualifiedColumn("c", "tenant_id"),
		))).
		Where(query.And(
			query.EqualValue(query.QualifiedColumn("c", "tenant_id"), route.TenantID),
			query.EqualValue(query.QualifiedColumn("c", "connection_key"), route.ConnectionKey),
			query.EqualValue(query.QualifiedColumn("c", "connection_revision"), route.ConnectionRevision),
			query.EqualValue(query.QualifiedColumn("c", "status"), providerConnectionActive),
			query.EqualValue(query.QualifiedColumn("p", "tenant_id"), route.TenantID),
			query.EqualValue(query.QualifiedColumn("p", "pricing_revision"), route.PricingRevision),
			query.EqualValue(query.QualifiedColumn("p", "status"), pricingRevisionPublished),
		)).
		Build()
	if err != nil {
		return domain.ErrConfigurationUnavailable
	}
	var connectionKey, pricingRevision string
	err = database.QueryRowContext(ctx, statement, arguments...).Scan(&connectionKey, &pricingRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrConfigurationConflict
	}
	if err != nil {
		return domain.ErrConfigurationUnavailable
	}
	if connectionKey != route.ConnectionKey || pricingRevision != route.PricingRevision {
		return domain.ErrConfigurationConflict
	}
	return nil
}

func loadRouteDefinitionForUpdate(
	ctx context.Context,
	database sqlhost.DBTX,
	profile ormdriver.Profile,
	renderer query.Renderer,
	tenantID, routeKey string,
) (domain.RouteDefinition, error) {
	selector := query.NewSelectBuilder(renderer, modelRouteTable).
		Columns(
			"tenant_id", "route_key", "route_revision", "connection_key", "connection_revision",
			"pricing_revision", "protocol", "upstream_model", "max_request_bytes", "max_output_tokens",
			"max_requests_per_minute", "max_concurrent_invocations", "max_invocation_duration_ms", "status",
		).
		Where(query.And(query.Equal("tenant_id", tenantID), query.Equal("route_key", routeKey)))
	locked, err := profile.ApplyClaimLock(selector, false)
	if err != nil {
		return domain.RouteDefinition{}, domain.ErrConfigurationUnavailable
	}
	statement, arguments, err := locked.Build()
	if err != nil {
		return domain.RouteDefinition{}, domain.ErrConfigurationUnavailable
	}
	var route domain.RouteDefinition
	var protocol string
	err = database.QueryRowContext(ctx, statement, arguments...).Scan(
		&route.TenantID, &route.RouteKey, &route.RouteRevision, &route.ConnectionKey,
		&route.ConnectionRevision, &route.PricingRevision, &protocol, &route.UpstreamModel,
		&route.MaxRequestBytes, &route.MaxOutputTokens, &route.MaxRequestsPerMinute,
		&route.MaxConcurrentInvocations, &route.MaxInvocationDurationMillis, &route.Status,
	)
	if err != nil {
		return domain.RouteDefinition{}, err
	}
	route.Protocol = domain.Protocol(protocol)
	if route.Validate() != nil || route.TenantID != tenantID || route.RouteKey != routeKey {
		return domain.RouteDefinition{}, domain.ErrConfigurationConflict
	}
	return route, nil
}

func insertRouteDefinition(
	ctx context.Context,
	database sqlhost.DBTX,
	renderer query.Renderer,
	route domain.RouteDefinition,
	now time.Time,
) (int64, error) {
	statement, arguments, err := query.NewInsertBuilder(renderer, modelRouteTable).
		Columns(
			"tenant_id", "route_key", "route_revision", "connection_key", "connection_revision",
			"pricing_revision", "protocol", "upstream_model", "max_request_bytes", "max_output_tokens",
			"max_requests_per_minute", "max_concurrent_invocations", "max_invocation_duration_ms",
			"status", "updated_at_ms",
		).
		Values(
			route.TenantID, route.RouteKey, route.RouteRevision, route.ConnectionKey, route.ConnectionRevision,
			route.PricingRevision, string(route.Protocol), route.UpstreamModel, route.MaxRequestBytes,
			route.MaxOutputTokens, route.MaxRequestsPerMinute, route.MaxConcurrentInvocations,
			route.MaxInvocationDurationMillis, route.Status, now.UTC().UnixMilli(),
		).
		OnConflictDoNothing("tenant_id", "route_key").
		Build()
	if err != nil {
		return 0, err
	}
	result, err := database.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func updateRouteDefinition(
	ctx context.Context,
	database sqlhost.DBTX,
	renderer query.Renderer,
	route domain.RouteDefinition,
	expectedRevision string,
	now time.Time,
) (int64, error) {
	statement, arguments, err := query.NewUpdateBuilder(renderer, modelRouteTable).
		Set("route_revision", route.RouteRevision).
		Set("connection_key", route.ConnectionKey).
		Set("connection_revision", route.ConnectionRevision).
		Set("pricing_revision", route.PricingRevision).
		Set("protocol", string(route.Protocol)).
		Set("upstream_model", route.UpstreamModel).
		Set("max_request_bytes", route.MaxRequestBytes).
		Set("max_output_tokens", route.MaxOutputTokens).
		Set("max_requests_per_minute", route.MaxRequestsPerMinute).
		Set("max_concurrent_invocations", route.MaxConcurrentInvocations).
		Set("max_invocation_duration_ms", route.MaxInvocationDurationMillis).
		Set("status", route.Status).
		Set("updated_at_ms", now.UTC().UnixMilli()).
		Where(query.And(
			query.Equal("tenant_id", route.TenantID), query.Equal("route_key", route.RouteKey),
			query.Equal("route_revision", expectedRevision),
		)).
		Build()
	if err != nil {
		return 0, err
	}
	result, err := database.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func configurationReceiptReplay(
	ctx context.Context,
	database sqlhost.DBTX,
	renderer query.Renderer,
	mutation domain.ConfigurationMutation,
) (bool, error) {
	statement, arguments, err := query.NewSelectBuilder(renderer, modelConfigurationReceiptTable).
		Columns("command_digest").
		Where(query.And(
			query.Equal("tenant_id", mutation.Principal.TenantID),
			query.Equal("operation", mutation.Operation),
			query.Equal("mutation_id", mutation.MutationID),
		)).
		Build()
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	var commandDigest string
	err = database.QueryRowContext(ctx, statement, arguments...).Scan(&commandDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, domain.ErrConfigurationUnavailable
	}
	if commandDigest != mutation.CommandDigest {
		return false, domain.ErrConfigurationConflict
	}
	return true, nil
}

func persistConfigurationMutation(
	ctx context.Context,
	database sqlhost.DBTX,
	profile ormdriver.Profile,
	renderer query.Renderer,
	mutation domain.ConfigurationMutation,
	event domain.ModelAuditEvent,
	now time.Time,
) error {
	if event.Validate() != nil || event.EventID != mutation.AuditEventID() ||
		event.Event != mutation.Operation || event.TenantID != mutation.Principal.TenantID ||
		event.AuthorizationRevision != mutation.Principal.AuthorizationRevision ||
		!event.OccurredAt.Equal(now.UTC()) {
		return domain.ErrConfigurationInvalid
	}
	auditStatement, auditArguments, err := query.NewInsertBuilder(renderer, modelAuditEventTable).
		Columns(
			"tenant_id", "event_id", "event", "principal_type", "user_id", "runtime_id",
			"application_key", "audience", "authorization_revision", "route_key", "route_revision",
			"connection_key", "connection_revision", "pricing_revision", "secret_id", "grant_id",
			"purpose", "result", "occurred_at_ms",
		).
		Values(
			event.TenantID, event.EventID, event.Event, string(event.PrincipalType), event.UserID,
			event.RuntimeID, event.ApplicationKey, event.Audience, event.AuthorizationRevision,
			event.RouteKey, event.RouteRevision, event.ConnectionKey, event.ConnectionRevision,
			event.PricingRevision, event.SecretID, event.GrantID, event.Purpose, event.Result,
			event.OccurredAt.UTC().UnixMilli(),
		).
		Build()
	if err != nil {
		return domain.ErrConfigurationUnavailable
	}
	if _, err := database.ExecContext(ctx, auditStatement, auditArguments...); err != nil {
		return classifyConfigurationError(profile, err)
	}
	receiptStatement, receiptArguments, err := query.NewInsertBuilder(renderer, modelConfigurationReceiptTable).
		Columns("tenant_id", "operation", "mutation_id", "command_digest", "created_at_ms").
		Values(
			mutation.Principal.TenantID, mutation.Operation, mutation.MutationID,
			mutation.CommandDigest, now.UTC().UnixMilli(),
		).
		Build()
	if err != nil {
		return domain.ErrConfigurationUnavailable
	}
	if _, err := database.ExecContext(ctx, receiptStatement, receiptArguments...); err != nil {
		return classifyConfigurationError(profile, err)
	}
	return nil
}

func baseConfigurationAuditEvent(mutation domain.ConfigurationMutation, now time.Time) domain.ModelAuditEvent {
	return domain.ModelAuditEvent{
		EventID: mutation.AuditEventID(), Event: mutation.Operation, PrincipalType: domain.PrincipalHuman,
		TenantID: mutation.Principal.TenantID, UserID: mutation.Principal.SubjectID,
		Audience: domain.GatewayAudience, AuthorizationRevision: mutation.Principal.AuthorizationRevision,
		Result: "succeeded", OccurredAt: now.UTC(),
	}
}

func connectionAuditEvent(
	connection domain.ProviderConnectionRevision,
	mutation domain.ConfigurationMutation,
	now time.Time,
) domain.ModelAuditEvent {
	event := baseConfigurationAuditEvent(mutation, now)
	event.ConnectionKey = connection.ConnectionKey
	event.ConnectionRevision = connection.ConnectionRevision
	event.SecretID = connection.CredentialSecretID
	event.GrantID = connection.CredentialGrantID
	event.Purpose = connection.CredentialPurpose
	return event
}

func pricingAuditEvent(
	pricing domain.PricingRevisionRecord,
	mutation domain.ConfigurationMutation,
	now time.Time,
) domain.ModelAuditEvent {
	event := baseConfigurationAuditEvent(mutation, now)
	event.PricingRevision = pricing.Pricing.PricingRevision
	return event
}

func routeAuditEvent(
	route domain.RouteDefinition,
	mutation domain.ConfigurationMutation,
	now time.Time,
) domain.ModelAuditEvent {
	event := baseConfigurationAuditEvent(mutation, now)
	event.RouteKey = route.RouteKey
	event.RouteRevision = route.RouteRevision
	event.ConnectionKey = route.ConnectionKey
	event.ConnectionRevision = route.ConnectionRevision
	event.PricingRevision = route.PricingRevision
	return event
}

func classifyConfigurationError(profile ormdriver.Profile, err error) error {
	if err == nil {
		return nil
	}
	switch profile.ClassifyError(err) {
	case ormdriver.ErrorConflict, ormdriver.ErrorConstraintViolation:
		return domain.ErrConfigurationConflict
	default:
		return domain.ErrConfigurationUnavailable
	}
}

var (
	_ handlers.PublishConnectionCapabilities = (*SQLConfigurationWriter)(nil)
	_ handlers.PublishPricingCapabilities    = (*SQLConfigurationWriter)(nil)
	_ handlers.RetirePricingCapabilities     = (*SQLConfigurationWriter)(nil)
	_ handlers.PublishRouteCapabilities      = (*SQLConfigurationWriter)(nil)
	_ handlers.RevokeConnectionCapabilities  = (*SQLConfigurationWriter)(nil)
	_ handlers.DisableRouteCapabilities      = (*SQLConfigurationWriter)(nil)
)
