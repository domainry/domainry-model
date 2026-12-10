package modelgateway

import (
	"context"
	"database/sql"
	"errors"

	ormdriver "github.com/domainry/domainry-orm/driver"
	"github.com/domainry/domainry-orm/schema"
)

const (
	modelProviderConnectionTable   = "model_provider_connection_revisions"
	modelPricingRevisionTable      = "model_pricing_revisions"
	modelRouteTable                = "model_routes"
	modelConfigurationReceiptTable = "model_configuration_receipts"
	modelAuditEventTable           = "model_audit_events"
	modelManagementSecurityTable   = "model_management_security_events"
	modelManagementRateLimitTable  = "model_management_rate_limit_buckets"
	invocationAttemptTable         = "model_invocation_attempts"
	invocationCompletionTable      = "model_invocation_completions"
	settlementOutboxTable          = "model_settlement_outbox"
	invocationLimitBucketTable     = "model_invocation_limit_buckets"
	invocationPermitTable          = "model_invocation_permits"
	runtimeDPoPReplayTable         = "model_runtime_dpop_replays"
	baselineChecksum               = "sha256:9a877ad4c39aa1ce133f734d7ca7034f7d2c05bafc52d38059e739c3436bc88d"
)

type MigrationApplier interface {
	ApplyOwnedMigration(context.Context, string, uint, string, string, func(context.Context) error) error
}

func ApplyMigrations(ctx context.Context, applier MigrationApplier, database *sql.DB, profile ormdriver.Profile, renderer schema.Renderer) error {
	if ctx == nil || applier == nil || database == nil || profile == nil || renderer == nil {
		return errors.New("model gateway migration dependencies are required")
	}
	return applier.ApplyOwnedMigration(ctx, "modelgateway", 1, "baseline", baselineChecksum, func(ctx context.Context) error {
		builders := []*schema.TableBuilder{
			schema.NewTable(renderer, modelConfigurationReceiptTable).IfNotExists().Columns(
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("operation", schema.TextKey(63)).NotNull().ASCIIKey(),
				schema.Column("mutation_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("command_digest", schema.TextKey(64)).NotNull().ASCIIKey(),
				schema.Column("created_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("tenant_id", "operation", "mutation_id"),
			schema.NewTable(renderer, modelAuditEventTable).IfNotExists().Columns(
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("event_id", schema.TextKey(64)).NotNull().ASCIIKey(),
				schema.Column("event", schema.TextKey(63)).NotNull().ASCIIKey(),
				schema.Column("principal_type", schema.TextKey(32)).NotNull().ASCIIKey(),
				schema.Column("user_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("runtime_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("application_key", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("audience", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("authorization_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("route_key", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("route_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("connection_key", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("connection_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("pricing_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("secret_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("grant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("purpose", schema.TextKey(63)).NotNull().ASCIIKey(),
				schema.Column("result", schema.TextKey(32)).NotNull().ASCIIKey(),
				schema.Column("occurred_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("tenant_id", "event_id"),
			schema.NewTable(renderer, modelManagementSecurityTable).IfNotExists().Columns(
				schema.Column("event_id", schema.TextKey(64)).NotNull().ASCIIKey(),
				schema.Column("event", schema.TextKey(63)).NotNull().ASCIIKey(),
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("user_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("authorization_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("endpoint_policy", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("method", schema.TextKey(16)).NotNull().ASCIIKey(),
				schema.Column("reason", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("origin_digest", schema.TextKey(64)).NotNull().ASCIIKey(),
				schema.Column("occurred_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("event_id"),
			schema.NewTable(renderer, modelManagementRateLimitTable).IfNotExists().Columns(
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("user_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("endpoint_policy", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("window_started_at_ms", schema.BigInt()).NotNull(),
				schema.Column("request_count", schema.BigInt()).NotNull(),
				schema.Column("revision", schema.BigInt()).NotNull(),
				schema.Column("updated_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("tenant_id", "user_id", "endpoint_policy"),
			schema.NewTable(renderer, modelProviderConnectionTable).IfNotExists().Columns(
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("connection_key", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("connection_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("provider", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("upstream_origin", schema.TextKey(2048)).NotNull(),
				schema.Column("credential_secret_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("credential_grant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("credential_purpose", schema.TextKey(63)).NotNull().ASCIIKey(),
				schema.Column("auth_scheme", schema.TextKey(63)).NotNull().ASCIIKey(),
				schema.Column("auth_header_name", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("status", schema.TextKey(32)).NotNull().ASCIIKey(),
				schema.Column("revision", schema.BigInt()).NotNull(),
				schema.Column("created_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("tenant_id", "connection_key", "connection_revision"),
			schema.NewTable(renderer, modelPricingRevisionTable).IfNotExists().Columns(
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("pricing_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("currency", schema.TextKey(3)).NotNull().ASCIIKey(),
				schema.Column("input_provider_micros_per_million", schema.BigInt()).NotNull(),
				schema.Column("output_provider_micros_per_million", schema.BigInt()).NotNull(),
				schema.Column("cache_read_provider_micros_per_million", schema.BigInt()).NotNull(),
				schema.Column("cache_write_provider_micros_per_million", schema.BigInt()).NotNull(),
				schema.Column("input_credit_units_per_million", schema.BigInt()).NotNull(),
				schema.Column("output_credit_units_per_million", schema.BigInt()).NotNull(),
				schema.Column("cache_read_credit_units_per_million", schema.BigInt()).NotNull(),
				schema.Column("cache_write_credit_units_per_million", schema.BigInt()).NotNull(),
				schema.Column("status", schema.TextKey(32)).NotNull().ASCIIKey(),
				schema.Column("revision", schema.BigInt()).NotNull(),
				schema.Column("created_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("tenant_id", "pricing_revision"),
			schema.NewTable(renderer, modelRouteTable).IfNotExists().Columns(
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("route_key", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("route_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("connection_key", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("connection_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("pricing_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("protocol", schema.TextKey(63)).NotNull().ASCIIKey(),
				schema.Column("upstream_model", schema.TextKey(256)).NotNull(),
				schema.Column("max_request_bytes", schema.BigInt()).NotNull(),
				schema.Column("max_output_tokens", schema.BigInt()).NotNull(),
				schema.Column("max_requests_per_minute", schema.BigInt()).NotNull(),
				schema.Column("max_concurrent_invocations", schema.BigInt()).NotNull(),
				schema.Column("max_invocation_duration_ms", schema.BigInt()).NotNull(),
				schema.Column("status", schema.TextKey(32)).NotNull().ASCIIKey(),
				schema.Column("revision", schema.BigInt()).NotNull(),
				schema.Column("updated_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("tenant_id", "route_key"),
			schema.NewTable(renderer, invocationAttemptTable).IfNotExists().Columns(
				schema.Column("request_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("user_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("runtime_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("authorization_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("route_key", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("route_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("connection_key", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("connection_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("pricing_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("protocol", schema.TextKey(63)).NotNull().ASCIIKey(),
				schema.Column("provider", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("model", schema.TextKey(256)).NotNull(),
				schema.Column("requested_output_tokens", schema.BigInt()).NotNull(),
				schema.Column("streaming", schema.Boolean()).NotNull(),
				schema.Column("admission_digest", schema.TextKey(64)).NotNull().ASCIIKey(),
				schema.Column("status", schema.TextKey(32)).NotNull().ASCIIKey(),
				schema.Column("created_at_ms", schema.BigInt()).NotNull(),
				schema.Column("completed_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("tenant_id", "request_id"),
			schema.NewTable(renderer, invocationCompletionTable).IfNotExists().Columns(
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("request_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("reached_provider", schema.Boolean()).NotNull(),
				schema.Column("http_status", schema.BigInt()).NotNull(),
				schema.Column("input_tokens", schema.BigInt()).NotNull(),
				schema.Column("output_tokens", schema.BigInt()).NotNull(),
				schema.Column("cache_read_tokens", schema.BigInt()).NotNull(),
				schema.Column("cache_creation_tokens", schema.BigInt()).NotNull(),
				schema.Column("usage_source", schema.TextKey(64)).NotNull().ASCIIKey(),
				schema.Column("usage_trusted", schema.Boolean()).NotNull(),
				schema.Column("provider_reference", schema.TextKey(256)).NotNull(),
				schema.Column("outcome", schema.TextKey(32)).NotNull().ASCIIKey(),
				schema.Column("error_class", schema.TextKey(128)).NotNull().ASCIIKey(),
				schema.Column("first_token_millis", schema.BigInt()).NotNull(),
				schema.Column("duration_millis", schema.BigInt()).NotNull(),
				schema.Column("streaming", schema.Boolean()).NotNull(),
				schema.Column("stream_started", schema.Boolean()).NotNull(),
				schema.Column("stream_completed", schema.Boolean()).NotNull(),
				schema.Column("occurred_at_ms", schema.BigInt()).NotNull(),
				schema.Column("created_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("tenant_id", "request_id"),
			schema.NewTable(renderer, settlementOutboxTable).IfNotExists().Columns(
				schema.Column("request_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("state", schema.TextKey(32)).NotNull().ASCIIKey(),
				schema.Column("available_at_ms", schema.BigInt()).NotNull(),
				schema.Column("delivery_attempt", schema.BigInt()).NotNull(),
				schema.Column("lease_owner", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("lease_until_ms", schema.BigInt()).NotNull(),
				schema.Column("last_error_class", schema.TextKey(128)).NotNull().ASCIIKey(),
				schema.Column("created_at_ms", schema.BigInt()).NotNull(),
				schema.Column("updated_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("tenant_id", "request_id"),
			schema.NewTable(renderer, invocationLimitBucketTable).IfNotExists().Columns(
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("route_key", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("window_started_at_ms", schema.BigInt()).NotNull(),
				schema.Column("request_count", schema.BigInt()).NotNull(),
				schema.Column("revision", schema.BigInt()).NotNull(),
				schema.Column("updated_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("tenant_id", "route_key"),
			schema.NewTable(renderer, invocationPermitTable).IfNotExists().Columns(
				schema.Column("tenant_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("request_id", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("route_key", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("route_revision", schema.TextKey(200)).NotNull().ASCIIKey(),
				schema.Column("acquired_at_ms", schema.BigInt()).NotNull(),
				schema.Column("expires_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("tenant_id", "request_id"),
			schema.NewTable(renderer, runtimeDPoPReplayTable).IfNotExists().Columns(
				schema.Column("replay_digest", schema.TextKey(64)).NotNull().ASCIIKey(),
				schema.Column("expires_at_ms", schema.BigInt()).NotNull(),
				schema.Column("consumed_at_ms", schema.BigInt()).NotNull(),
			).PrimaryKey("replay_digest"),
		}
		for _, builder := range builders {
			statement, arguments, err := builder.Build()
			if err != nil {
				return err
			}
			if _, err := database.ExecContext(ctx, statement, arguments...); err != nil {
				return errors.New("create model gateway table")
			}
		}
		indexes := []*schema.IndexBuilder{
			schema.NewIndex(renderer, "idx_model_audit_tenant_time", modelAuditEventTable).Columns("tenant_id", "occurred_at_ms"),
			schema.NewIndex(renderer, "idx_model_management_security_time", modelManagementSecurityTable).Columns("occurred_at_ms"),
			schema.NewIndex(renderer, "idx_model_management_security_tenant", modelManagementSecurityTable).Columns("tenant_id", "occurred_at_ms"),
			schema.NewIndex(renderer, "idx_model_management_limit_updated", modelManagementRateLimitTable).Columns("updated_at_ms"),
			schema.NewIndex(renderer, "idx_model_route_connection", modelRouteTable).Columns("tenant_id", "connection_key", "connection_revision"),
			schema.NewIndex(renderer, "idx_model_route_pricing", modelRouteTable).Columns("tenant_id", "pricing_revision"),
			schema.NewIndex(renderer, "idx_model_attempt_tenant", invocationAttemptTable).Columns("tenant_id", "created_at_ms"),
			schema.NewIndex(renderer, "idx_model_outbox_delivery", settlementOutboxTable).Columns("state", "available_at_ms", "lease_until_ms", "created_at_ms"),
			schema.NewIndex(renderer, "idx_model_permit_active", invocationPermitTable).Columns("tenant_id", "route_key", "expires_at_ms"),
			schema.NewIndex(renderer, "idx_model_runtime_replay_expiry", runtimeDPoPReplayTable).Columns("expires_at_ms"),
		}
		for _, builder := range indexes {
			builder = profile.ApplyCreateIndex(builder)
			statement, arguments, err := builder.Build()
			if err != nil {
				return err
			}
			if _, err := database.ExecContext(ctx, statement, arguments...); err != nil && !profile.IsCreateIndexAlreadyExists(err) {
				return errors.New("create model gateway index")
			}
		}
		return nil
	})
}
