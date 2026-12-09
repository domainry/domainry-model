package modelgateway

import (
	"context"
	"database/sql"
	"errors"

	"github.com/domainry/domainry-orm/query"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

type SQLManagementSecurityAudit struct {
	database *sql.DB
	renderer query.Renderer
}

func NewSQLManagementSecurityAudit(database *sql.DB, renderer query.Renderer) (*SQLManagementSecurityAudit, error) {
	if database == nil || renderer == nil {
		return nil, errors.New("management security audit dependencies are required")
	}
	return &SQLManagementSecurityAudit{database: database, renderer: renderer}, nil
}

func (audit *SQLManagementSecurityAudit) RecordManagementSecurityEvent(ctx context.Context, event domain.ManagementSecurityEvent) error {
	if audit == nil || audit.database == nil || audit.renderer == nil || ctx == nil || event.Validate() != nil {
		return domain.ErrConfigurationInvalid
	}
	statement, arguments, err := query.NewInsertBuilder(audit.renderer, modelManagementSecurityTable).
		Columns(
			"event_id", "event", "tenant_id", "user_id", "authorization_revision", "endpoint_policy",
			"method", "reason", "origin_digest", "occurred_at_ms",
		).
		Values(
			event.EventID, event.Event, event.TenantID, event.UserID, event.AuthorizationRevision,
			event.EndpointPolicy, event.Method, event.Reason, event.OriginDigest, event.OccurredAt.UTC().UnixMilli(),
		).
		OnConflictDoNothing("event_id").
		Build()
	if err != nil {
		return domain.ErrConfigurationUnavailable
	}
	result, err := audit.database.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return domain.ErrConfigurationUnavailable
	}
	changed, err := result.RowsAffected()
	if err != nil || changed < 0 || changed > 1 {
		return domain.ErrConfigurationUnavailable
	}
	return nil
}
