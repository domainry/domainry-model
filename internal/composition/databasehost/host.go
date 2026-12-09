package databasehost

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	ormdialect "github.com/domainry/domainry-orm/dialect"
	ormdriver "github.com/domainry/domainry-orm/driver"
	ormmysql "github.com/domainry/domainry-orm/mysql"
	ormpostgres "github.com/domainry/domainry-orm/postgres"
	ormsqlite "github.com/domainry/domainry-orm/sqlite"
	mysqldriver "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type Config struct {
	Driver     string
	DSN        string
	Schema     string
	SQLitePath string
}

func ConfigFromEnvironment() (Config, error) {
	config := Config{
		Driver:     strings.ToLower(environment("DATABASE_DRIVER", "sqlite")),
		DSN:        strings.TrimSpace(os.Getenv("DATABASE_DSN")),
		Schema:     strings.TrimSpace(os.Getenv("DATABASE_SCHEMA")),
		SQLitePath: environment("APP_DB_PATH", "data/praxis-llm-gateway.db"),
	}
	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

func (config Config) Validate() error {
	switch strings.ToLower(strings.TrimSpace(config.Driver)) {
	case "sqlite":
		if strings.TrimSpace(config.SQLitePath) == "" || config.DSN != "" || config.Schema != "" {
			return errors.New("SQLite requires APP_DB_PATH and rejects DATABASE_DSN/DATABASE_SCHEMA")
		}
	case "postgres":
		if strings.TrimSpace(config.DSN) == "" {
			return errors.New("PostgreSQL requires DATABASE_DSN")
		}
	case "mysql", "tidb":
		if strings.TrimSpace(config.DSN) == "" || config.Schema != "" {
			return errors.New("MySQL/TiDB require DATABASE_DSN and reject DATABASE_SCHEMA")
		}
	default:
		return fmt.Errorf("unsupported database driver %q", config.Driver)
	}
	return nil
}

type Host struct {
	database *sql.DB
	profile  ormdriver.Profile
	renderer ormdialect.Renderer
	driver   string
	schema   string
	filePath string
}

func Open(ctx context.Context, config Config) (*Host, error) {
	if ctx == nil {
		return nil, errors.New("database context is required")
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	profile, rendererName, sqlDriver, dsn, filePath, err := resolveConnection(config)
	if err != nil {
		return nil, err
	}
	renderer, err := ormdialect.ParseRenderer(rendererName, strings.TrimSpace(config.Schema), "")
	if err != nil {
		return nil, err
	}
	database, err := sql.Open(sqlDriver, dsn)
	if err != nil {
		return nil, fmt.Errorf("open %s database", config.Driver)
	}
	if rendererName == "sqlite" {
		database.SetMaxOpenConns(1)
	} else {
		database.SetMaxOpenConns(20)
		database.SetMaxIdleConns(5)
		database.SetConnMaxLifetime(30 * time.Minute)
	}
	pingContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := database.PingContext(pingContext); err != nil {
		_ = database.Close()
		return nil, fmt.Errorf("connect %s database", config.Driver)
	}
	if err := verifyDatabaseEngine(pingContext, database, strings.ToLower(strings.TrimSpace(config.Driver))); err != nil {
		_ = database.Close()
		return nil, err
	}
	if filePath != "" {
		if err := secureOpenedSQLite(filePath); err != nil {
			_ = database.Close()
			return nil, err
		}
	}
	return &Host{
		database: database,
		profile:  profile,
		renderer: renderer,
		driver:   strings.ToLower(strings.TrimSpace(config.Driver)),
		schema:   strings.TrimSpace(config.Schema),
		filePath: filePath,
	}, nil
}

func (host *Host) Close() error {
	if host == nil || host.database == nil {
		return nil
	}
	return host.database.Close()
}

func (host *Host) Ping(ctx context.Context) error {
	if host == nil || host.database == nil {
		return errors.New("database host is unavailable")
	}
	return host.database.PingContext(ctx)
}

func (host *Host) Database() *sql.DB             { return host.database }
func (host *Host) Profile() ormdriver.Profile    { return host.profile }
func (host *Host) Renderer() ormdialect.Renderer { return host.renderer }
func (host *Host) Driver() string                { return host.driver }
func (host *Host) Schema() string                { return host.schema }
func (host *Host) FilePath() string              { return host.filePath }

func resolveConnection(config Config) (ormdriver.Profile, string, string, string, string, error) {
	switch strings.ToLower(strings.TrimSpace(config.Driver)) {
	case "sqlite":
		absolute, err := secureSQLitePath(config.SQLitePath)
		if err != nil {
			return nil, "", "", "", "", err
		}
		dsn := (&url.URL{Scheme: "file", Path: absolute}).String() + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
		return ormsqlite.NewProfile(), "sqlite", "sqlite", dsn, absolute, nil
	case "postgres":
		return ormpostgres.NewProfile(), "postgres", "pgx", strings.TrimSpace(config.DSN), "", nil
	case "mysql":
		return ormmysql.NewProfile(), "mysql", "mysql", strings.TrimSpace(config.DSN), "", nil
	case "tidb":
		dsn, err := tiDBDSN(config.DSN)
		if err != nil {
			return nil, "", "", "", "", err
		}
		return newTiDBProfile(), "mysql", "mysql", dsn, "", nil
	default:
		return nil, "", "", "", "", fmt.Errorf("unsupported database driver %q", config.Driver)
	}
}

func tiDBDSN(value string) (string, error) {
	config, err := mysqldriver.ParseDSN(strings.TrimSpace(value))
	if err != nil {
		return "", errors.New("DATABASE_DSN is not a valid TiDB DSN")
	}
	if config.Params == nil {
		config.Params = make(map[string]string)
	}
	for key := range config.Params {
		if strings.EqualFold(key, "tidb_skip_isolation_level_check") {
			return "", errors.New("TiDB isolation-level checks cannot be disabled")
		}
		if strings.EqualFold(key, "tidb_txn_mode") {
			delete(config.Params, key)
		}
	}
	config.Params["tidb_txn_mode"] = "'pessimistic'"
	return config.FormatDSN(), nil
}

func verifyDatabaseEngine(ctx context.Context, database *sql.DB, driver string) error {
	if driver != "mysql" && driver != "tidb" {
		return nil
	}
	var version string
	if err := database.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version); err != nil {
		return fmt.Errorf("verify %s database engine", driver)
	}
	isTiDB := strings.Contains(strings.ToLower(version), "tidb")
	if driver == "tidb" && !isTiDB {
		return errors.New("DATABASE_DRIVER=tidb requires a TiDB server")
	}
	if driver == "mysql" && isTiDB {
		return errors.New("TiDB must use DATABASE_DRIVER=tidb")
	}
	return nil
}

func secureSQLitePath(value string) (string, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(value))
	if err != nil || strings.TrimSpace(value) == "" {
		return "", errors.New("SQLite database path is invalid")
	}
	directory := filepath.Dir(absolute)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", err
	}
	information, err := os.Lstat(directory)
	if err != nil || !information.IsDir() || information.Mode()&os.ModeSymlink != 0 || information.Mode().Perm()&0o022 != 0 {
		return "", errors.New("SQLite database directory is unsafe")
	}
	information, statErr := os.Lstat(absolute)
	if errors.Is(statErr, os.ErrNotExist) {
		file, err := os.OpenFile(absolute, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			return "", errors.New("create SQLite database")
		}
		if err := file.Close(); err != nil {
			return "", errors.New("close SQLite database")
		}
		information, statErr = os.Lstat(absolute)
	}
	if statErr != nil {
		return "", statErr
	}
	if !information.Mode().IsRegular() || information.Mode()&os.ModeSymlink != 0 || information.Mode().Perm()&0o077 != 0 {
		return "", errors.New("SQLite database file is unsafe")
	}
	if stat, ok := information.Sys().(*syscall.Stat_t); !ok || stat.Nlink != 1 {
		return "", errors.New("SQLite database must have exactly one link")
	}
	return absolute, nil
}

func secureOpenedSQLite(path string) error {
	information, err := os.Lstat(path)
	if err != nil || !information.Mode().IsRegular() || information.Mode()&os.ModeSymlink != 0 || information.Mode().Perm()&0o077 != 0 {
		return errors.New("SQLite database file is unsafe")
	}
	if stat, ok := information.Sys().(*syscall.Stat_t); !ok || stat.Nlink != 1 {
		return errors.New("SQLite database must have exactly one link")
	}
	return nil
}

func environment(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}
