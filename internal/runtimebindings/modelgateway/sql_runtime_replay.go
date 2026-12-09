package modelgateway

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"time"

	ormdriver "github.com/domainry/domainry-orm/driver"
	"github.com/domainry/domainry-orm/query"
)

const runtimeReplayCleanupInterval = time.Minute

type SQLRuntimeReplayStore struct {
	database    *sql.DB
	profile     ormdriver.Profile
	renderer    query.Renderer
	lastCleanup atomic.Int64
}

func NewSQLRuntimeReplayStore(database *sql.DB, profile ormdriver.Profile, renderer query.Renderer) (*SQLRuntimeReplayStore, error) {
	if database == nil || profile == nil || renderer == nil {
		return nil, errors.New("SQL runtime replay store dependencies are required")
	}
	return &SQLRuntimeReplayStore{database: database, profile: profile, renderer: renderer}, nil
}

func (store *SQLRuntimeReplayStore) Consume(ctx context.Context, key string, now, expiresAt time.Time) (bool, error) {
	if store == nil || store.database == nil || store.profile == nil || store.renderer == nil || ctx == nil ||
		key == "" || len(key) > 256 || now.IsZero() || !expiresAt.After(now) || expiresAt.Sub(now) > 2*time.Minute {
		return false, errors.New("runtime DPoP replay input is invalid")
	}
	now = now.UTC()
	expiresAt = expiresAt.UTC()
	digest := sha256.Sum256([]byte(key))
	replayDigest := hex.EncodeToString(digest[:])
	transaction, err := store.profile.BeginWrite(ctx, store.database)
	if err != nil {
		return false, err
	}
	defer transaction.Rollback(ctx)
	deleteStatement, deleteArguments, err := query.NewDeleteBuilder(store.renderer, runtimeDPoPReplayTable).
		Where(query.And(
			query.Equal("replay_digest", replayDigest),
			query.LessThanOrEqual("expires_at_ms", now.UnixMilli()),
		)).
		Build()
	if err != nil {
		return false, err
	}
	if _, err := transaction.ExecContext(ctx, deleteStatement, deleteArguments...); err != nil {
		return false, err
	}
	insertStatement, insertArguments, err := query.NewInsertBuilder(store.renderer, runtimeDPoPReplayTable).
		Columns("replay_digest", "expires_at_ms", "consumed_at_ms").
		Values(replayDigest, expiresAt.UnixMilli(), now.UnixMilli()).
		OnConflictDoNothing("replay_digest").
		Build()
	if err != nil {
		return false, err
	}
	result, err := transaction.ExecContext(ctx, insertStatement, insertArguments...)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return false, err
	}
	store.cleanupExpired(ctx, now)
	return changed == 1, nil
}

func (store *SQLRuntimeReplayStore) cleanupExpired(ctx context.Context, now time.Time) {
	cutoff := now.UnixMilli()
	previous := store.lastCleanup.Load()
	if cutoff-previous < runtimeReplayCleanupInterval.Milliseconds() || !store.lastCleanup.CompareAndSwap(previous, cutoff) {
		return
	}
	statement, arguments, err := query.NewDeleteBuilder(store.renderer, runtimeDPoPReplayTable).
		Where(query.LessThanOrEqual("expires_at_ms", cutoff)).
		Build()
	if err != nil {
		return
	}
	_, _ = store.database.ExecContext(ctx, statement, arguments...)
}
