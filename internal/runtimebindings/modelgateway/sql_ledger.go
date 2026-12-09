package modelgateway

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"time"

	ormdriver "github.com/domainry/domainry-orm/driver"
	"github.com/domainry/domainry-orm/query"
	"github.com/domainry/domainry-orm/sqlhost"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

const (
	maximumSettlementClaimAttempts = 8
	invocationStatusInFlight       = "in_flight"
	invocationStatusCompleted      = "completed"
	outboxStateAwaiting            = "awaiting_completion"
	outboxStatePending             = "pending"
	outboxStateDelivering          = "delivering"
	outboxStateRetry               = "retry"
	outboxStateSettled             = "settled"
	outboxStateFailed              = "failed"
)

var attemptColumns = []string{
	"request_id", "tenant_id", "user_id", "runtime_id", "authorization_revision", "route_key", "route_revision",
	"connection_key", "connection_revision", "pricing_revision", "protocol", "provider", "model", "requested_output_tokens",
	"streaming", "admission_digest",
}

var completionColumns = []string{
	"tenant_id", "request_id", "reached_provider", "http_status", "input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens",
	"usage_source", "usage_trusted", "provider_reference", "outcome", "error_class", "first_token_millis", "duration_millis",
	"streaming", "stream_started", "stream_completed", "occurred_at_ms",
}

type SQLLedger struct {
	database *sql.DB
	profile  ormdriver.Profile
	renderer query.Renderer
	clock    func() time.Time
}

func NewSQLLedger(database *sql.DB, profile ormdriver.Profile, renderer query.Renderer) (*SQLLedger, error) {
	if database == nil || profile == nil || renderer == nil {
		return nil, errors.New("SQL ledger dependencies are required")
	}
	return &SQLLedger{database: database, profile: profile, renderer: renderer, clock: func() time.Time { return time.Now().UTC() }}, nil
}

func (ledger *SQLLedger) Begin(ctx context.Context, attempt domain.InvocationAttempt) error {
	if ctx == nil || attempt.Validate() != nil {
		return domain.ErrInvalidRequest
	}
	now := ledger.clock().UTC().UnixMilli()
	transaction, err := ledger.profile.BeginWrite(ctx, ledger.database)
	if err != nil {
		return err
	}
	defer transaction.Rollback(ctx)
	insert := query.NewInsertBuilder(ledger.renderer, invocationAttemptTable).
		Columns(append(attemptColumns, "status", "created_at_ms", "completed_at_ms")...).
		Values(
			attempt.RequestID, attempt.TenantID, attempt.UserID, attempt.RuntimeID, attempt.AuthorizationRevision,
			attempt.RouteKey, attempt.RouteRevision, attempt.ConnectionKey, attempt.ConnectionRevision,
			attempt.PricingRevision, string(attempt.Protocol), attempt.Provider, attempt.Model, attempt.RequestedOutputTokens,
			attempt.Streaming, attempt.AdmissionDigest, invocationStatusInFlight, now, int64(0),
		).
		OnConflictDoNothing("tenant_id", "request_id")
	statement, arguments, err := insert.Build()
	if err != nil {
		return err
	}
	result, err := transaction.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 1 {
		insertOutbox := query.NewInsertBuilder(ledger.renderer, settlementOutboxTable).
			Columns(
				"request_id", "tenant_id", "state", "available_at_ms", "delivery_attempt", "lease_owner",
				"lease_until_ms", "last_error_class", "created_at_ms", "updated_at_ms",
			).
			Values(attempt.RequestID, attempt.TenantID, outboxStateAwaiting, now, int64(0), "", int64(0), "", now, now)
		statement, arguments, err = insertOutbox.Build()
		if err != nil {
			return err
		}
		if _, err := transaction.ExecContext(ctx, statement, arguments...); err != nil {
			return err
		}
		return transaction.Commit(ctx)
	}
	stored, status, err := ledger.loadAttempt(ctx, transaction, attempt.TenantID, attempt.RequestID)
	if err != nil || !reflect.DeepEqual(stored, attempt) {
		return domain.ErrInvocationConflict
	}
	if status == invocationStatusCompleted {
		return domain.ErrInvocationCompleted
	}
	return domain.ErrInvocationInProgress
}

func (ledger *SQLLedger) Complete(ctx context.Context, completion domain.InvocationCompletion) error {
	if ctx == nil || completion.Validate() != nil {
		return domain.ErrInvalidRequest
	}
	now := ledger.clock().UTC().UnixMilli()
	transaction, err := ledger.profile.BeginWrite(ctx, ledger.database)
	if err != nil {
		return err
	}
	defer transaction.Rollback(ctx)
	insertCompletion := query.NewInsertBuilder(ledger.renderer, invocationCompletionTable).
		Columns(append(completionColumns, "created_at_ms")...).
		Values(
			completion.TenantID, completion.RequestID, completion.ReachedProvider, completion.HTTPStatus, completion.InputTokens, completion.OutputTokens,
			completion.CacheReadTokens, completion.CacheCreationTokens, completion.UsageSource, completion.UsageTrusted,
			completion.ProviderReference, completion.Outcome, completion.ErrorClass,
			completion.FirstTokenMillis, completion.DurationMillis, completion.Streaming, completion.StreamStarted,
			completion.StreamCompleted, completion.OccurredAt.UTC().UnixMilli(), now,
		).
		OnConflictDoNothing("tenant_id", "request_id")
	statement, arguments, err := insertCompletion.Build()
	if err != nil {
		return err
	}
	result, err := transaction.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 0 {
		stored, loadErr := ledger.loadCompletion(ctx, transaction, completion.TenantID, completion.RequestID)
		if loadErr != nil || !reflect.DeepEqual(stored, completion) {
			return domain.ErrInvocationConflict
		}
		return nil
	}
	update := query.NewUpdateBuilder(ledger.renderer, invocationAttemptTable).
		Set("status", invocationStatusCompleted).
		Set("completed_at_ms", now).
		Where(query.And(
			query.Equal("tenant_id", completion.TenantID),
			query.Equal("request_id", completion.RequestID),
			query.Equal("status", invocationStatusInFlight),
		))
	statement, arguments, err = update.Build()
	if err != nil {
		return err
	}
	result, err = transaction.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return domain.ErrInvocationConflict
	}
	activateOutbox := query.NewUpdateBuilder(ledger.renderer, settlementOutboxTable).
		Set("state", outboxStatePending).
		Set("available_at_ms", now).
		Set("updated_at_ms", now).
		Where(query.And(
			query.Equal("tenant_id", completion.TenantID),
			query.Equal("request_id", completion.RequestID),
			query.Equal("state", outboxStateAwaiting),
		))
	statement, arguments, err = activateOutbox.Build()
	if err != nil {
		return err
	}
	result, err = transaction.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	changed, err = result.RowsAffected()
	if err != nil || changed != 1 {
		return domain.ErrInvocationConflict
	}
	return transaction.Commit(ctx)
}

func (ledger *SQLLedger) ClaimSettlements(ctx context.Context, worker string, now time.Time, lease time.Duration, limit int) ([]domain.SettlementEnvelope, error) {
	worker = strings.TrimSpace(worker)
	if ctx == nil || !safeOpaqueValue(worker, 200) || now.IsZero() || lease <= 0 || lease > 5*time.Minute || limit <= 0 || limit > 100 {
		return nil, domain.ErrInvalidRequest
	}
	for range maximumSettlementClaimAttempts {
		claimed, err := ledger.claimSettlementsOnce(ctx, worker, now, lease, limit)
		if err == nil {
			return claimed, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		kind := ledger.profile.ClassifyError(err)
		if kind != ormdriver.ErrorSerialization && kind != ormdriver.ErrorDeadlock {
			if errors.Is(err, domain.ErrInvocationConflict) {
				return nil, err
			}
			return nil, domain.ErrSettlementPending
		}
	}
	return nil, domain.ErrSettlementPending
}

func (ledger *SQLLedger) claimSettlementsOnce(ctx context.Context, worker string, now time.Time, lease time.Duration, limit int) ([]domain.SettlementEnvelope, error) {
	nowMilliseconds := now.UTC().UnixMilli()
	leaseUntil := now.Add(lease).UTC().UnixMilli()
	transaction, err := ledger.profile.BeginWrite(ctx, ledger.database)
	if err != nil {
		return nil, err
	}
	defer transaction.Rollback(ctx)
	selectCandidates := query.NewSelectBuilder(ledger.renderer, settlementOutboxTable).
		Columns("tenant_id", "request_id").
		Where(query.And(
			query.In("state", outboxStatePending, outboxStateRetry, outboxStateDelivering),
			query.LessThanOrEqual("available_at_ms", nowMilliseconds),
			query.LessThanOrEqual("lease_until_ms", nowMilliseconds),
		)).
		OrderBy(query.Ascending("created_at_ms"), query.Ascending("tenant_id"), query.Ascending("request_id")).
		Limit(limit)
	if ledger.profile.Capabilities().SkipLocked {
		selectCandidates, err = ledger.profile.ApplyClaimLock(selectCandidates, true)
		if err != nil {
			return nil, err
		}
	}
	statement, arguments, err := selectCandidates.Build()
	if err != nil {
		return nil, err
	}
	rows, err := transaction.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	type candidateKey struct {
		tenantID  string
		requestID string
	}
	candidates := make([]candidateKey, 0, limit)
	for rows.Next() {
		var candidate candidateKey
		if err := rows.Scan(&candidate.tenantID, &candidate.requestID); err != nil {
			rows.Close()
			return nil, err
		}
		candidates = append(candidates, candidate)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	claimed := make([]domain.SettlementEnvelope, 0, len(candidates))
	for _, candidate := range candidates {
		update := query.NewUpdateBuilder(ledger.renderer, settlementOutboxTable).
			Set("state", outboxStateDelivering).
			Set("lease_owner", worker).
			Set("lease_until_ms", leaseUntil).
			Set("updated_at_ms", nowMilliseconds).
			SetExpression("delivery_attempt", query.Add(query.Column("delivery_attempt"), query.Value(1))).
			Where(query.And(
				query.Equal("tenant_id", candidate.tenantID),
				query.Equal("request_id", candidate.requestID),
				query.In("state", outboxStatePending, outboxStateRetry, outboxStateDelivering),
				query.LessThanOrEqual("available_at_ms", nowMilliseconds),
				query.LessThanOrEqual("lease_until_ms", nowMilliseconds),
			))
		statement, arguments, err = update.Build()
		if err != nil {
			return nil, err
		}
		result, err := transaction.ExecContext(ctx, statement, arguments...)
		if err != nil {
			return nil, err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return nil, err
		}
		if changed != 1 {
			continue
		}
		envelope, err := ledger.loadEnvelope(ctx, transaction, candidate.tenantID, candidate.requestID)
		if err != nil {
			return nil, err
		}
		claimed = append(claimed, envelope)
	}
	if err := transaction.Commit(ctx); err != nil {
		return nil, err
	}
	return claimed, nil
}

func (ledger *SQLLedger) MarkSettlementSettled(ctx context.Context, tenantID, requestID, worker string, now time.Time) error {
	return ledger.finishDelivery(ctx, tenantID, requestID, worker, outboxStateSettled, "", now, now)
}

func (ledger *SQLLedger) MarkSettlementRetry(ctx context.Context, tenantID, requestID, worker, errorClass string, availableAt time.Time, now time.Time) error {
	if !safeOpaqueValue(errorClass, 128) || availableAt.Before(now) {
		return domain.ErrInvalidRequest
	}
	return ledger.finishDelivery(ctx, tenantID, requestID, worker, outboxStateRetry, errorClass, availableAt, now)
}

func (ledger *SQLLedger) MarkSettlementFailed(ctx context.Context, tenantID, requestID, worker, errorClass string, now time.Time) error {
	if !safeOpaqueValue(errorClass, 128) {
		return domain.ErrInvalidRequest
	}
	return ledger.finishDelivery(ctx, tenantID, requestID, worker, outboxStateFailed, errorClass, now, now)
}

func (ledger *SQLLedger) finishDelivery(ctx context.Context, tenantID, requestID, worker, state, errorClass string, availableAt, now time.Time) error {
	tenantID, requestID, worker = strings.TrimSpace(tenantID), strings.TrimSpace(requestID), strings.TrimSpace(worker)
	if ctx == nil || !safeOpaqueValue(tenantID, 200) || !safeOpaqueValue(requestID, 200) || !safeOpaqueValue(worker, 200) || now.IsZero() || availableAt.IsZero() {
		return domain.ErrInvalidRequest
	}
	update := query.NewUpdateBuilder(ledger.renderer, settlementOutboxTable).
		Set("state", state).
		Set("available_at_ms", availableAt.UTC().UnixMilli()).
		Set("lease_owner", "").
		Set("lease_until_ms", int64(0)).
		Set("last_error_class", errorClass).
		Set("updated_at_ms", now.UTC().UnixMilli()).
		Where(query.And(
			query.Equal("tenant_id", tenantID),
			query.Equal("request_id", requestID),
			query.Equal("state", outboxStateDelivering),
			query.Equal("lease_owner", worker),
		))
	statement, arguments, err := update.Build()
	if err != nil {
		return err
	}
	result, err := ledger.database.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return domain.ErrInvocationConflict
	}
	return nil
}

func (ledger *SQLLedger) loadEnvelope(ctx context.Context, database sqlhost.DBTX, tenantID, requestID string) (domain.SettlementEnvelope, error) {
	attempt, status, err := ledger.loadAttempt(ctx, database, tenantID, requestID)
	if err != nil || status != invocationStatusCompleted {
		return domain.SettlementEnvelope{}, domain.ErrInvocationConflict
	}
	completion, err := ledger.loadCompletion(ctx, database, tenantID, requestID)
	if err != nil {
		return domain.SettlementEnvelope{}, err
	}
	statement, arguments, err := query.NewSelectBuilder(ledger.renderer, settlementOutboxTable).
		Columns("delivery_attempt").
		Where(query.And(query.Equal("tenant_id", tenantID), query.Equal("request_id", requestID))).
		Build()
	if err != nil {
		return domain.SettlementEnvelope{}, err
	}
	var deliveryAttempt int64
	if err := database.QueryRowContext(ctx, statement, arguments...).Scan(&deliveryAttempt); err != nil || deliveryAttempt <= 0 {
		return domain.SettlementEnvelope{}, domain.ErrInvocationConflict
	}
	return domain.SettlementEnvelope{Attempt: attempt, Completion: completion, DeliveryAttempt: deliveryAttempt}, nil
}

func (ledger *SQLLedger) loadAttempt(ctx context.Context, database sqlhost.DBTX, tenantID, requestID string) (domain.InvocationAttempt, string, error) {
	statement, arguments, err := query.NewSelectBuilder(ledger.renderer, invocationAttemptTable).
		Columns(append(attemptColumns, "status")...).
		Where(query.And(query.Equal("tenant_id", tenantID), query.Equal("request_id", requestID))).
		Build()
	if err != nil {
		return domain.InvocationAttempt{}, "", err
	}
	var attempt domain.InvocationAttempt
	var protocol, status string
	err = database.QueryRowContext(ctx, statement, arguments...).Scan(
		&attempt.RequestID, &attempt.TenantID, &attempt.UserID, &attempt.RuntimeID, &attempt.AuthorizationRevision,
		&attempt.RouteKey, &attempt.RouteRevision, &attempt.ConnectionKey, &attempt.ConnectionRevision,
		&attempt.PricingRevision, &protocol, &attempt.Provider, &attempt.Model, &attempt.RequestedOutputTokens,
		&attempt.Streaming, &attempt.AdmissionDigest, &status,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.InvocationAttempt{}, "", domain.ErrInvocationConflict
	}
	if err != nil {
		return domain.InvocationAttempt{}, "", domain.ErrInvocationConflict
	}
	attempt.Protocol = domain.Protocol(protocol)
	if attempt.Validate() != nil || status != invocationStatusInFlight && status != invocationStatusCompleted {
		return domain.InvocationAttempt{}, "", domain.ErrInvocationConflict
	}
	return attempt, status, nil
}

func (ledger *SQLLedger) loadCompletion(ctx context.Context, database sqlhost.DBTX, tenantID, requestID string) (domain.InvocationCompletion, error) {
	statement, arguments, err := query.NewSelectBuilder(ledger.renderer, invocationCompletionTable).
		Columns(completionColumns...).
		Where(query.And(query.Equal("tenant_id", tenantID), query.Equal("request_id", requestID))).
		Build()
	if err != nil {
		return domain.InvocationCompletion{}, err
	}
	var completion domain.InvocationCompletion
	var occurredAt int64
	err = database.QueryRowContext(ctx, statement, arguments...).Scan(
		&completion.TenantID, &completion.RequestID, &completion.ReachedProvider, &completion.HTTPStatus, &completion.InputTokens, &completion.OutputTokens,
		&completion.CacheReadTokens, &completion.CacheCreationTokens, &completion.UsageSource, &completion.UsageTrusted,
		&completion.ProviderReference, &completion.Outcome, &completion.ErrorClass,
		&completion.FirstTokenMillis, &completion.DurationMillis, &completion.Streaming, &completion.StreamStarted,
		&completion.StreamCompleted, &occurredAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.InvocationCompletion{}, domain.ErrInvocationConflict
	}
	completion.OccurredAt = time.UnixMilli(occurredAt).UTC()
	if err != nil || completion.Validate() != nil {
		return domain.InvocationCompletion{}, domain.ErrInvocationConflict
	}
	return completion, nil
}

func safeOpaqueValue(value string, maximum int) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maximum {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}
