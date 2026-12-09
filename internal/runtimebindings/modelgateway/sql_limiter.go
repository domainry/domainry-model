package modelgateway

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	ormdriver "github.com/domainry/domainry-orm/driver"
	"github.com/domainry/domainry-orm/query"
	"github.com/domainry/domainry-orm/sqlhost"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

const maximumLimitCASAttempts = 8

var errLimitCASConflict = errors.New("invocation limit compare-and-swap conflict")

type SQLInvocationLimiter struct {
	database *sql.DB
	profile  ormdriver.Profile
	renderer query.Renderer
	driver   string
	now      func(context.Context, sqlhost.DBTX) (time.Time, error)
}

func NewSQLInvocationLimiter(database *sql.DB, profile ormdriver.Profile, renderer query.Renderer, driver string) (*SQLInvocationLimiter, error) {
	driver = strings.ToLower(strings.TrimSpace(driver))
	if database == nil || profile == nil || renderer == nil || driver != "sqlite" && driver != "postgres" && driver != "mysql" && driver != "tidb" {
		return nil, errors.New("SQL invocation limiter dependencies are invalid")
	}
	limiter := &SQLInvocationLimiter{database: database, profile: profile, renderer: renderer, driver: driver}
	limiter.now = limiter.databaseTime
	return limiter, nil
}

func (limiter *SQLInvocationLimiter) Acquire(ctx context.Context, request domain.InvocationLimitRequest) (domain.InvocationPermit, error) {
	if ctx == nil || request.Validate() != nil {
		return domain.InvocationPermit{}, domain.ErrInvalidRequest
	}
	for attempt := 0; attempt < maximumLimitCASAttempts; attempt++ {
		permit, err := limiter.acquireOnce(ctx, request)
		kind := limiter.profile.ClassifyError(err)
		if errors.Is(err, errLimitCASConflict) || kind == ormdriver.ErrorSerialization || kind == ormdriver.ErrorDeadlock {
			continue
		}
		if err == nil || errors.Is(err, domain.ErrInvocationRateLimited) || errors.Is(err, domain.ErrInvocationConcurrency) || errors.Is(err, domain.ErrInvocationConflict) {
			return permit, err
		}
		return domain.InvocationPermit{}, domain.ErrInvocationLimitState
	}
	return domain.InvocationPermit{}, domain.ErrInvocationLimitState
}

func (limiter *SQLInvocationLimiter) acquireOnce(ctx context.Context, request domain.InvocationLimitRequest) (domain.InvocationPermit, error) {
	transaction, err := limiter.profile.BeginWrite(ctx, limiter.database)
	if err != nil {
		return domain.InvocationPermit{}, err
	}
	defer transaction.Rollback(ctx)

	now, err := limiter.now(ctx, transaction)
	if err != nil || now.IsZero() {
		return domain.InvocationPermit{}, domain.ErrInvocationLimitState
	}
	now = now.UTC()
	windowStartedAt := now.Truncate(time.Minute)
	if err := limiter.ensureBucket(ctx, transaction, request, windowStartedAt, now); err != nil {
		return domain.InvocationPermit{}, err
	}
	storedPermit, found, err := limiter.loadPermit(ctx, transaction, request.TenantID, request.RequestID)
	if err != nil {
		return domain.InvocationPermit{}, err
	}
	if found {
		if storedPermit.RouteKey != request.RouteKey || storedPermit.RouteRevision != request.RouteRevision || storedPermit.Validate() != nil {
			return domain.InvocationPermit{}, domain.ErrInvocationConflict
		}
		if storedPermit.ExpiresAt.After(now) {
			if err := transaction.Commit(ctx); err != nil {
				return domain.InvocationPermit{}, err
			}
			return storedPermit, nil
		}
		if err := limiter.deletePermit(ctx, transaction, storedPermit); err != nil {
			return domain.InvocationPermit{}, err
		}
	}

	storedWindow, requestCount, revision, err := limiter.loadBucket(ctx, transaction, request.TenantID, request.RouteKey)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.InvocationPermit{}, errLimitCASConflict
	}
	if err != nil {
		return domain.InvocationPermit{}, err
	}
	if revision < 1 || requestCount < 0 || storedWindow.After(windowStartedAt) {
		return domain.InvocationPermit{}, domain.ErrInvocationLimitState
	}
	if storedWindow.Before(windowStartedAt) {
		requestCount = 0
	}
	if requestCount >= request.Limits.MaxRequestsPerMinute {
		return domain.InvocationPermit{}, domain.ErrInvocationRateLimited
	}
	active, err := limiter.countActive(ctx, transaction, request.TenantID, request.RouteKey, now, request.Limits.MaxConcurrentInvocations)
	if err != nil {
		return domain.InvocationPermit{}, err
	}
	if active >= request.Limits.MaxConcurrentInvocations {
		return domain.InvocationPermit{}, domain.ErrInvocationConcurrency
	}
	updated, err := limiter.advanceBucket(ctx, transaction, request, revision, windowStartedAt, requestCount+1, now)
	if err != nil {
		return domain.InvocationPermit{}, err
	}
	if !updated {
		return domain.InvocationPermit{}, errLimitCASConflict
	}
	permit := domain.InvocationPermit{
		TenantID: request.TenantID, RequestID: request.RequestID, RouteKey: request.RouteKey, RouteRevision: request.RouteRevision,
		AcquiredAt: now, ExpiresAt: now.Add(request.Limits.LeaseDuration()),
	}
	if permit.Validate() != nil {
		return domain.InvocationPermit{}, domain.ErrInvocationLimitState
	}
	inserted, err := limiter.insertPermit(ctx, transaction, permit)
	if err != nil {
		return domain.InvocationPermit{}, err
	}
	if !inserted {
		return domain.InvocationPermit{}, errLimitCASConflict
	}
	if err := transaction.Commit(ctx); err != nil {
		return domain.InvocationPermit{}, err
	}
	return permit, nil
}

func (limiter *SQLInvocationLimiter) Release(ctx context.Context, permit domain.InvocationPermit) error {
	if ctx == nil || permit.Validate() != nil {
		return domain.ErrInvalidRequest
	}
	statement, arguments, err := query.NewDeleteBuilder(limiter.renderer, invocationPermitTable).
		Where(query.And(
			query.Equal("tenant_id", permit.TenantID),
			query.Equal("request_id", permit.RequestID),
			query.Equal("route_key", permit.RouteKey),
			query.Equal("route_revision", permit.RouteRevision),
		)).
		Build()
	if err != nil {
		return domain.ErrInvocationLimitState
	}
	if _, err := limiter.database.ExecContext(ctx, statement, arguments...); err != nil {
		return domain.ErrInvocationLimitState
	}
	return nil
}

func (limiter *SQLInvocationLimiter) ensureBucket(ctx context.Context, database sqlhost.DBTX, request domain.InvocationLimitRequest, windowStartedAt, now time.Time) error {
	statement, arguments, err := query.NewInsertBuilder(limiter.renderer, invocationLimitBucketTable).
		Columns("tenant_id", "route_key", "window_started_at_ms", "request_count", "revision", "updated_at_ms").
		Values(request.TenantID, request.RouteKey, windowStartedAt.UnixMilli(), int64(0), int64(1), now.UnixMilli()).
		OnConflictDoNothing("tenant_id", "route_key").
		Build()
	if err != nil {
		return err
	}
	_, err = database.ExecContext(ctx, statement, arguments...)
	return err
}

func (limiter *SQLInvocationLimiter) loadBucket(ctx context.Context, database sqlhost.DBTX, tenantID, routeKey string) (time.Time, int64, int64, error) {
	builder, err := limiter.profile.ApplyClaimLock(query.NewSelectBuilder(limiter.renderer, invocationLimitBucketTable).
		Columns("window_started_at_ms", "request_count", "revision").
		Where(query.And(query.Equal("tenant_id", tenantID), query.Equal("route_key", routeKey))), false)
	if err != nil {
		return time.Time{}, 0, 0, err
	}
	statement, arguments, err := builder.Build()
	if err != nil {
		return time.Time{}, 0, 0, err
	}
	var windowStartedAt, requestCount, revision int64
	if err := database.QueryRowContext(ctx, statement, arguments...).Scan(&windowStartedAt, &requestCount, &revision); err != nil {
		return time.Time{}, 0, 0, err
	}
	return time.UnixMilli(windowStartedAt).UTC(), requestCount, revision, nil
}

func (limiter *SQLInvocationLimiter) advanceBucket(ctx context.Context, database sqlhost.DBTX, request domain.InvocationLimitRequest, revision int64, windowStartedAt time.Time, requestCount int64, now time.Time) (bool, error) {
	statement, arguments, err := query.NewUpdateBuilder(limiter.renderer, invocationLimitBucketTable).
		Set("window_started_at_ms", windowStartedAt.UnixMilli()).
		Set("request_count", requestCount).
		Set("revision", revision+1).
		Set("updated_at_ms", now.UnixMilli()).
		Where(query.And(
			query.Equal("tenant_id", request.TenantID),
			query.Equal("route_key", request.RouteKey),
			query.Equal("revision", revision),
		)).
		Build()
	if err != nil {
		return false, err
	}
	result, err := database.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

func (limiter *SQLInvocationLimiter) countActive(ctx context.Context, database sqlhost.DBTX, tenantID, routeKey string, now time.Time, maximum int64) (int64, error) {
	builder, err := limiter.profile.ApplyClaimLock(query.NewSelectBuilder(limiter.renderer, invocationPermitTable).
		Columns("request_id").
		Where(query.And(
			query.Equal("tenant_id", tenantID),
			query.Equal("route_key", routeKey),
			query.GreaterThan("expires_at_ms", now.UnixMilli()),
		)).
		Limit(int(maximum)), false)
	if err != nil {
		return 0, err
	}
	statement, arguments, err := builder.Build()
	if err != nil {
		return 0, err
	}
	rows, err := database.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var count int64
	for rows.Next() {
		var requestID string
		if err := rows.Scan(&requestID); err != nil {
			return 0, err
		}
		count++
	}
	return count, rows.Err()
}

func (limiter *SQLInvocationLimiter) loadPermit(ctx context.Context, database sqlhost.DBTX, tenantID, requestID string) (domain.InvocationPermit, bool, error) {
	builder, err := limiter.profile.ApplyClaimLock(query.NewSelectBuilder(limiter.renderer, invocationPermitTable).
		Columns("tenant_id", "request_id", "route_key", "route_revision", "acquired_at_ms", "expires_at_ms").
		Where(query.And(query.Equal("tenant_id", tenantID), query.Equal("request_id", requestID))), false)
	if err != nil {
		return domain.InvocationPermit{}, false, err
	}
	statement, arguments, err := builder.Build()
	if err != nil {
		return domain.InvocationPermit{}, false, err
	}
	var permit domain.InvocationPermit
	var acquiredAt, expiresAt int64
	err = database.QueryRowContext(ctx, statement, arguments...).Scan(
		&permit.TenantID, &permit.RequestID, &permit.RouteKey, &permit.RouteRevision, &acquiredAt, &expiresAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.InvocationPermit{}, false, nil
	}
	if err != nil {
		return domain.InvocationPermit{}, false, err
	}
	permit.AcquiredAt = time.UnixMilli(acquiredAt).UTC()
	permit.ExpiresAt = time.UnixMilli(expiresAt).UTC()
	return permit, true, nil
}

func (limiter *SQLInvocationLimiter) insertPermit(ctx context.Context, database sqlhost.DBTX, permit domain.InvocationPermit) (bool, error) {
	statement, arguments, err := query.NewInsertBuilder(limiter.renderer, invocationPermitTable).
		Columns("tenant_id", "request_id", "route_key", "route_revision", "acquired_at_ms", "expires_at_ms").
		Values(permit.TenantID, permit.RequestID, permit.RouteKey, permit.RouteRevision, permit.AcquiredAt.UnixMilli(), permit.ExpiresAt.UnixMilli()).
		OnConflictDoNothing("tenant_id", "request_id").
		Build()
	if err != nil {
		return false, err
	}
	result, err := database.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

func (limiter *SQLInvocationLimiter) deletePermit(ctx context.Context, database sqlhost.DBTX, permit domain.InvocationPermit) error {
	statement, arguments, err := query.NewDeleteBuilder(limiter.renderer, invocationPermitTable).
		Where(query.And(
			query.Equal("tenant_id", permit.TenantID),
			query.Equal("request_id", permit.RequestID),
			query.Equal("route_key", permit.RouteKey),
			query.Equal("route_revision", permit.RouteRevision),
		)).
		Build()
	if err != nil {
		return err
	}
	_, err = database.ExecContext(ctx, statement, arguments...)
	return err
}

func (limiter *SQLInvocationLimiter) databaseTime(ctx context.Context, database sqlhost.DBTX) (time.Time, error) {
	statement := ""
	switch limiter.driver {
	case "sqlite":
		statement = "SELECT CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)"
	case "postgres":
		statement = "SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS BIGINT)"
	case "mysql", "tidb":
		statement = "SELECT CAST(UNIX_TIMESTAMP(CURRENT_TIMESTAMP(3)) * 1000 AS SIGNED)"
	default:
		return time.Time{}, domain.ErrInvocationLimitState
	}
	var milliseconds int64
	if err := database.QueryRowContext(ctx, statement).Scan(&milliseconds); err != nil || milliseconds <= 0 {
		return time.Time{}, domain.ErrInvocationLimitState
	}
	return time.UnixMilli(milliseconds).UTC(), nil
}
