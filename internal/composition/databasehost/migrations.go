package databasehost

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/domainry/domainry-orm/query"
	"github.com/domainry/domainry-orm/schema"
)

const migrationLedgerTable = "_schema_migrations"

var migrationIdentityPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

type MigrationCoordinator struct {
	host *Host
	mu   sync.Mutex
}

func NewMigrationCoordinator(host *Host) (*MigrationCoordinator, error) {
	if host == nil || host.database == nil || host.profile == nil {
		return nil, errors.New("migration coordinator requires a database host")
	}
	return &MigrationCoordinator{host: host}, nil
}

func (coordinator *MigrationCoordinator) ApplyOwnedMigration(
	ctx context.Context,
	owner string,
	version uint,
	name string,
	checksum string,
	apply func(context.Context) error,
) error {
	owner, name, checksum = strings.TrimSpace(owner), strings.TrimSpace(name), strings.TrimSpace(checksum)
	if ctx == nil || !migrationIdentityPattern.MatchString(owner) || version == 0 || !migrationIdentityPattern.MatchString(name) || checksum == "" || apply == nil {
		return errors.New("owned migration is invalid")
	}
	coordinator.mu.Lock()
	defer coordinator.mu.Unlock()
	release, err := coordinator.acquireDatabaseLock(ctx)
	if err != nil {
		return err
	}
	defer release()
	if err := coordinator.ensureLedger(ctx); err != nil {
		return err
	}
	path := fmt.Sprintf("module_%s_%06d_%s", owner, version, name)
	appliedChecksum, dirty, found, err := coordinator.read(ctx, path)
	if err != nil {
		return err
	}
	if found {
		return validateAppliedMigration(path, checksum, appliedChecksum, dirty)
	}
	insert := query.NewInsertBuilder(coordinator.host.renderer, migrationLedgerTable).
		Columns("path", "version", "name", "owner", "checksum", "dirty", "applied_at_ms", "duration_ms", "instance_id").
		Values(path, int64(version), name, owner, checksum, true, int64(0), int64(0), "praxis-llm-gateway").
		OnConflictDoNothing("path")
	statement, arguments, err := insert.Build()
	if err != nil {
		return err
	}
	result, err := coordinator.host.database.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return fmt.Errorf("record migration %s", path)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		appliedChecksum, dirty, found, err = coordinator.read(ctx, path)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("migration.concurrent_state_missing: %s", path)
		}
		return validateAppliedMigration(path, checksum, appliedChecksum, dirty)
	}
	started := time.Now()
	if err := apply(ctx); err != nil {
		return fmt.Errorf("migration.failed: %s", path)
	}
	complete := query.NewUpdateBuilder(coordinator.host.renderer, migrationLedgerTable).
		Set("dirty", false).
		Set("applied_at_ms", time.Now().UTC().UnixMilli()).
		Set("duration_ms", time.Since(started).Milliseconds()).
		Where(query.And(
			query.Equal("path", path),
			query.Equal("checksum", checksum),
			query.Equal("dirty", true),
		))
	statement, arguments, err = complete.Build()
	if err != nil {
		return err
	}
	result, err = coordinator.host.database.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return fmt.Errorf("complete migration %s", path)
	}
	changed, err = result.RowsAffected()
	if err != nil || changed != 1 {
		return fmt.Errorf("complete migration %s: ledger state changed", path)
	}
	return nil
}

func (coordinator *MigrationCoordinator) acquireDatabaseLock(ctx context.Context) (func(), error) {
	switch coordinator.host.driver {
	case "sqlite":
		return func() {}, nil
	case "postgres":
		connection, err := coordinator.host.database.Conn(ctx)
		if err != nil {
			return nil, errors.New("acquire migration connection")
		}
		key := migrationLockKey("praxis-llm-gateway")
		if _, err := connection.ExecContext(ctx, "SELECT pg_advisory_lock($1)", key); err != nil {
			_ = connection.Close()
			return nil, errors.New("acquire migration lock")
		}
		return func() {
			_, _ = connection.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", key)
			_ = connection.Close()
		}, nil
	case "mysql", "tidb":
		connection, err := coordinator.host.database.Conn(ctx)
		if err != nil {
			return nil, errors.New("acquire migration connection")
		}
		var acquired sql.NullInt64
		if err := connection.QueryRowContext(ctx, "SELECT GET_LOCK(?, ?)", "praxis-llm-gateway:migrations", 30).Scan(&acquired); err != nil || !acquired.Valid || acquired.Int64 != 1 {
			_ = connection.Close()
			return nil, errors.New("acquire migration lock")
		}
		return func() {
			_, _ = connection.ExecContext(context.Background(), "SELECT RELEASE_LOCK(?)", "praxis-llm-gateway:migrations")
			_ = connection.Close()
		}, nil
	default:
		return nil, errors.New("unsupported migration database driver")
	}
}

func migrationLockKey(namespace string) int64 {
	hash := fnv.New64a()
	_, _ = hash.Write([]byte(namespace))
	return int64(hash.Sum64() & uint64(^uint64(0)>>1))
}

func (coordinator *MigrationCoordinator) ensureLedger(ctx context.Context) error {
	builder := schema.NewTable(coordinator.host.renderer, migrationLedgerTable).IfNotExists().Columns(
		schema.Column("path", schema.TextKey(191)).NotNull(),
		schema.Column("version", schema.BigInt()).NotNull(),
		schema.Column("name", schema.TextKey(63)).NotNull(),
		schema.Column("owner", schema.TextKey(63)).NotNull(),
		schema.Column("checksum", schema.TextKey(128)).NotNull(),
		schema.Column("dirty", schema.Boolean()).NotNull(),
		schema.Column("applied_at_ms", schema.BigInt()).NotNull(),
		schema.Column("duration_ms", schema.BigInt()).NotNull(),
		schema.Column("instance_id", schema.TextKey(63)).NotNull(),
	).PrimaryKey("path")
	statement, arguments, err := builder.Build()
	if err != nil {
		return err
	}
	if _, err := coordinator.host.database.ExecContext(ctx, statement, arguments...); err != nil {
		return errors.New("prepare migration ledger")
	}
	return nil
}

func (coordinator *MigrationCoordinator) read(ctx context.Context, path string) (string, bool, bool, error) {
	statement, arguments, err := query.NewSelectBuilder(coordinator.host.renderer, migrationLedgerTable).
		Columns("checksum", "dirty").
		Where(query.Equal("path", path)).
		Build()
	if err != nil {
		return "", false, false, err
	}
	var checksum string
	var dirty bool
	err = coordinator.host.database.QueryRowContext(ctx, statement, arguments...).Scan(&checksum, &dirty)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, false, nil
	}
	if err != nil {
		return "", false, false, err
	}
	return checksum, dirty, true, nil
}

func validateAppliedMigration(path, expectedChecksum, actualChecksum string, dirty bool) error {
	if actualChecksum != expectedChecksum {
		return fmt.Errorf("migration.checksum_drift: %s", path)
	}
	if dirty {
		return fmt.Errorf("migration.dirty: %s", path)
	}
	return nil
}
