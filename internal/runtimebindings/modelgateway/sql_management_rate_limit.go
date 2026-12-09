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

const maximumManagementRateLimitCASAttempts = 8

var errManagementRateLimitCASConflict = errors.New("management rate limit compare-and-swap conflict")

type SQLManagementRateLimiter struct {
	database *sql.DB
	profile  ormdriver.Profile
	renderer query.Renderer
	driver   string
	now      func(context.Context, sqlhost.DBTX) (time.Time, error)
}

func NewSQLManagementRateLimiter(database *sql.DB, profile ormdriver.Profile, renderer query.Renderer, driver string) (*SQLManagementRateLimiter, error) {
	driver = strings.ToLower(strings.TrimSpace(driver))
	if database == nil || profile == nil || renderer == nil || driver != "sqlite" && driver != "postgres" && driver != "mysql" && driver != "tidb" {
		return nil, errors.New("SQL management rate limiter dependencies are invalid")
	}
	limiter := &SQLManagementRateLimiter{database: database, profile: profile, renderer: renderer, driver: driver}
	limiter.now = limiter.databaseTime
	return limiter, nil
}

func (limiter *SQLManagementRateLimiter) AllowManagementRequest(ctx context.Context, request domain.ManagementRateLimitRequest) (domain.ManagementRateLimitDecision, error) {
	if ctx == nil || request.Validate() != nil {
		return domain.ManagementRateLimitDecision{}, domain.ErrConfigurationInvalid
	}
	for attempt := 0; attempt < maximumManagementRateLimitCASAttempts; attempt++ {
		decision, err := limiter.allowOnce(ctx, request)
		if err == nil {
			return decision, nil
		}
		kind := limiter.profile.ClassifyError(err)
		if !errors.Is(err, errManagementRateLimitCASConflict) && kind != ormdriver.ErrorSerialization && kind != ormdriver.ErrorDeadlock {
			return domain.ManagementRateLimitDecision{}, domain.ErrConfigurationUnavailable
		}
	}
	return domain.ManagementRateLimitDecision{}, domain.ErrConfigurationUnavailable
}

func (limiter *SQLManagementRateLimiter) allowOnce(ctx context.Context, request domain.ManagementRateLimitRequest) (domain.ManagementRateLimitDecision, error) {
	transaction, err := limiter.profile.BeginWrite(ctx, limiter.database)
	if err != nil {
		return domain.ManagementRateLimitDecision{}, err
	}
	defer transaction.Rollback(ctx)
	now, err := limiter.now(ctx, transaction)
	if err != nil || now.IsZero() {
		return domain.ManagementRateLimitDecision{}, domain.ErrConfigurationUnavailable
	}
	now = now.UTC()
	window := time.Duration(request.WindowSeconds) * time.Second
	windowMilliseconds := window.Milliseconds()
	windowStartedAt := time.UnixMilli(now.UnixMilli() / windowMilliseconds * windowMilliseconds).UTC()
	if err := limiter.ensureManagementRateLimitBucket(ctx, transaction, request, windowStartedAt, now); err != nil {
		return domain.ManagementRateLimitDecision{}, err
	}
	storedWindow, count, revision, err := limiter.loadManagementRateLimitBucket(ctx, transaction, request)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ManagementRateLimitDecision{}, errManagementRateLimitCASConflict
	}
	if err != nil {
		return domain.ManagementRateLimitDecision{}, err
	}
	if revision < 1 || count < 0 || storedWindow.After(windowStartedAt) {
		return domain.ManagementRateLimitDecision{}, domain.ErrConfigurationUnavailable
	}
	if storedWindow.Before(windowStartedAt) {
		count = 0
	}
	if count >= request.MaximumRequests {
		retryAfter := windowStartedAt.Add(window).Sub(now)
		decision := domain.ManagementRateLimitDecision{RetryAfter: retryAfter}
		if decision.Validate() != nil {
			return domain.ManagementRateLimitDecision{}, domain.ErrConfigurationUnavailable
		}
		return decision, nil
	}
	advanced, err := limiter.advanceManagementRateLimitBucket(ctx, transaction, request, revision, windowStartedAt, count+1, now)
	if err != nil {
		return domain.ManagementRateLimitDecision{}, err
	}
	if !advanced {
		return domain.ManagementRateLimitDecision{}, errManagementRateLimitCASConflict
	}
	if err := transaction.Commit(ctx); err != nil {
		return domain.ManagementRateLimitDecision{}, err
	}
	return domain.ManagementRateLimitDecision{Allowed: true}, nil
}

func (limiter *SQLManagementRateLimiter) ensureManagementRateLimitBucket(
	ctx context.Context,
	database sqlhost.DBTX,
	request domain.ManagementRateLimitRequest,
	windowStartedAt time.Time,
	now time.Time,
) error {
	statement, arguments, err := query.NewInsertBuilder(limiter.renderer, modelManagementRateLimitTable).
		Columns("tenant_id", "user_id", "endpoint_policy", "window_started_at_ms", "request_count", "revision", "updated_at_ms").
		Values(request.TenantID, request.UserID, request.EndpointPolicy, windowStartedAt.UnixMilli(), int64(0), int64(1), now.UnixMilli()).
		OnConflictDoNothing("tenant_id", "user_id", "endpoint_policy").
		Build()
	if err != nil {
		return err
	}
	_, err = database.ExecContext(ctx, statement, arguments...)
	return err
}

func (limiter *SQLManagementRateLimiter) loadManagementRateLimitBucket(
	ctx context.Context,
	database sqlhost.DBTX,
	request domain.ManagementRateLimitRequest,
) (time.Time, int64, int64, error) {
	builder := query.NewSelectBuilder(limiter.renderer, modelManagementRateLimitTable).
		Columns("window_started_at_ms", "request_count", "revision").
		Where(query.And(
			query.Equal("tenant_id", request.TenantID),
			query.Equal("user_id", request.UserID),
			query.Equal("endpoint_policy", request.EndpointPolicy),
		))
	builder, err := limiter.profile.ApplyClaimLock(builder, false)
	if err != nil {
		return time.Time{}, 0, 0, err
	}
	statement, arguments, err := builder.Build()
	if err != nil {
		return time.Time{}, 0, 0, err
	}
	var windowStartedAt, count, revision int64
	if err := database.QueryRowContext(ctx, statement, arguments...).Scan(&windowStartedAt, &count, &revision); err != nil {
		return time.Time{}, 0, 0, err
	}
	return time.UnixMilli(windowStartedAt).UTC(), count, revision, nil
}

func (limiter *SQLManagementRateLimiter) advanceManagementRateLimitBucket(
	ctx context.Context,
	database sqlhost.DBTX,
	request domain.ManagementRateLimitRequest,
	revision int64,
	windowStartedAt time.Time,
	count int64,
	now time.Time,
) (bool, error) {
	statement, arguments, err := buildManagementRateLimitBucketAdvance(
		limiter.renderer, request, revision, windowStartedAt, count, now,
	)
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

func buildManagementRateLimitBucketSelect(renderer query.Renderer, request domain.ManagementRateLimitRequest) (string, []any, error) {
	return query.NewSelectBuilder(renderer, modelManagementRateLimitTable).
		Columns("window_started_at_ms", "request_count", "revision").
		Where(query.And(
			query.Equal("tenant_id", request.TenantID),
			query.Equal("user_id", request.UserID),
			query.Equal("endpoint_policy", request.EndpointPolicy),
		)).
		Build()
}

func buildManagementRateLimitBucketAdvance(
	renderer query.Renderer,
	request domain.ManagementRateLimitRequest,
	revision int64,
	windowStartedAt time.Time,
	count int64,
	now time.Time,
) (string, []any, error) {
	return query.NewUpdateBuilder(renderer, modelManagementRateLimitTable).
		Set("window_started_at_ms", windowStartedAt.UnixMilli()).
		Set("request_count", count).
		Set("revision", revision+1).
		Set("updated_at_ms", now.UnixMilli()).
		Where(query.And(
			query.Equal("tenant_id", request.TenantID),
			query.Equal("user_id", request.UserID),
			query.Equal("endpoint_policy", request.EndpointPolicy),
			query.Equal("revision", revision),
		)).
		Build()
}

func (limiter *SQLManagementRateLimiter) databaseTime(ctx context.Context, database sqlhost.DBTX) (time.Time, error) {
	statement := ""
	switch limiter.driver {
	case "sqlite":
		statement = "SELECT CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)"
	case "postgres":
		statement = "SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS BIGINT)"
	case "mysql", "tidb":
		statement = "SELECT CAST(UNIX_TIMESTAMP(CURRENT_TIMESTAMP(3)) * 1000 AS SIGNED)"
	default:
		return time.Time{}, domain.ErrConfigurationUnavailable
	}
	var milliseconds int64
	if err := database.QueryRowContext(ctx, statement).Scan(&milliseconds); err != nil || milliseconds <= 0 {
		return time.Time{}, domain.ErrConfigurationUnavailable
	}
	return time.UnixMilli(milliseconds).UTC(), nil
}
