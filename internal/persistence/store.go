package persistence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	model "github.com/domainry/domainry-model/sdk"
	_ "modernc.org/sqlite"
)

var (
	ErrConflict = errors.New("conflict")
	ErrNotFound = errors.New("not found")
)

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	store := &Store{db: db}
	if err := store.initialize(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) initialize(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS model_catalog (
  model_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  model_key TEXT NOT NULL,
  status TEXT NOT NULL,
  version INTEGER NOT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (tenant_id, model_key)
);
CREATE TABLE IF NOT EXISTS model_policies (
  policy_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  status TEXT NOT NULL,
  version INTEGER NOT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS model_route_decisions (
  route_revision TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  policy_id TEXT,
  model_id TEXT,
  decision TEXT NOT NULL,
  reason TEXT NOT NULL,
  scope_hash TEXT NOT NULL,
  caller_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS idempotency_receipts (
  operation TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  response_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (operation, idempotency_key)
);
CREATE TABLE IF NOT EXISTS model_audit_events (
  event_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  event TEXT NOT NULL,
  caller_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_model_catalog_tenant ON model_catalog(tenant_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_model_policies_tenant ON model_policies(tenant_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_model_routes_tenant ON model_route_decisions(tenant_id, created_at DESC);
`)
	return err
}

func (s *Store) ListModels(ctx context.Context, tenantID string, activeOnly bool) ([]model.CatalogEntry, error) {
	query := `SELECT payload_json FROM model_catalog WHERE tenant_id=?`
	if activeOnly {
		query += ` AND status='active'`
	}
	query += ` ORDER BY model_key`
	rows, err := s.db.QueryContext(ctx, query, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []model.CatalogEntry{}
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var item model.CatalogEntry
		if err := json.Unmarshal([]byte(payload), &item); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) Model(ctx context.Context, tenantID, modelID string) (model.CatalogEntry, error) {
	var payload string
	err := s.db.QueryRowContext(ctx, `SELECT payload_json FROM model_catalog WHERE tenant_id=? AND model_id=?`, tenantID, modelID).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return model.CatalogEntry{}, ErrNotFound
	}
	if err != nil {
		return model.CatalogEntry{}, err
	}
	var item model.CatalogEntry
	if err := json.Unmarshal([]byte(payload), &item); err != nil {
		return model.CatalogEntry{}, err
	}
	return item, nil
}

func (s *Store) SaveModel(ctx context.Context, item model.CatalogEntry, expected int64, operation, key, fingerprint, callerID, eventID, event string) (model.CatalogEntry, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.CatalogEntry{}, false, err
	}
	defer tx.Rollback()
	if replay, found, err := receipt[model.CatalogEntry](ctx, tx, operation, key, fingerprint); err != nil || found {
		return replay, found, err
	}
	payload, err := json.Marshal(item)
	if err != nil {
		return model.CatalogEntry{}, false, err
	}
	if expected == 0 {
		_, err = tx.ExecContext(ctx, `INSERT INTO model_catalog(model_id,tenant_id,model_key,status,version,payload_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, item.ModelID, item.TenantID, item.Key, item.Status, item.Version, string(payload), formatTime(item.CreatedAt), formatTime(item.UpdatedAt))
	} else {
		var result sql.Result
		result, err = tx.ExecContext(ctx, `UPDATE model_catalog SET model_key=?,status=?,version=?,payload_json=?,updated_at=? WHERE tenant_id=? AND model_id=? AND version=?`, item.Key, item.Status, item.Version, string(payload), formatTime(item.UpdatedAt), item.TenantID, item.ModelID, expected)
		if err == nil {
			changed, _ := result.RowsAffected()
			if changed != 1 {
				return model.CatalogEntry{}, false, ErrConflict
			}
		}
	}
	if err != nil {
		return model.CatalogEntry{}, false, classifyConflict(err)
	}
	if err := insertAudit(ctx, tx, eventID, item.TenantID, "model", item.ModelID, event, callerID); err != nil {
		return model.CatalogEntry{}, false, err
	}
	if err := saveReceipt(ctx, tx, operation, key, fingerprint, item); err != nil {
		return model.CatalogEntry{}, false, err
	}
	return item, false, tx.Commit()
}

func (s *Store) ListPolicies(ctx context.Context, tenantID string, activeOnly bool) ([]model.Policy, error) {
	query := `SELECT payload_json FROM model_policies WHERE tenant_id=?`
	if activeOnly {
		query += ` AND status='active'`
	}
	query += ` ORDER BY priority DESC, name`
	rows, err := s.db.QueryContext(ctx, query, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []model.Policy{}
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var item model.Policy
		if err := json.Unmarshal([]byte(payload), &item); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) Policy(ctx context.Context, tenantID, policyID string) (model.Policy, error) {
	var payload string
	err := s.db.QueryRowContext(ctx, `SELECT payload_json FROM model_policies WHERE tenant_id=? AND policy_id=?`, tenantID, policyID).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Policy{}, ErrNotFound
	}
	if err != nil {
		return model.Policy{}, err
	}
	var item model.Policy
	if err := json.Unmarshal([]byte(payload), &item); err != nil {
		return model.Policy{}, err
	}
	return item, nil
}

func (s *Store) SavePolicy(ctx context.Context, item model.Policy, expected int64, operation, key, fingerprint, callerID, eventID, event string) (model.Policy, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.Policy{}, false, err
	}
	defer tx.Rollback()
	if replay, found, err := receipt[model.Policy](ctx, tx, operation, key, fingerprint); err != nil || found {
		return replay, found, err
	}
	payload, err := json.Marshal(item)
	if err != nil {
		return model.Policy{}, false, err
	}
	if expected == 0 {
		_, err = tx.ExecContext(ctx, `INSERT INTO model_policies(policy_id,tenant_id,name,status,version,payload_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, item.PolicyID, item.TenantID, item.Name, item.Status, item.Version, string(payload), formatTime(item.CreatedAt), formatTime(item.UpdatedAt))
	} else {
		var result sql.Result
		result, err = tx.ExecContext(ctx, `UPDATE model_policies SET name=?,status=?,version=?,payload_json=?,updated_at=? WHERE tenant_id=? AND policy_id=? AND version=?`, item.Name, item.Status, item.Version, string(payload), formatTime(item.UpdatedAt), item.TenantID, item.PolicyID, expected)
		if err == nil {
			changed, _ := result.RowsAffected()
			if changed != 1 {
				return model.Policy{}, false, ErrConflict
			}
		}
	}
	if err != nil {
		return model.Policy{}, false, classifyConflict(err)
	}
	if err := insertAudit(ctx, tx, eventID, item.TenantID, "policy", item.PolicyID, event, callerID); err != nil {
		return model.Policy{}, false, err
	}
	if err := saveReceipt(ctx, tx, operation, key, fingerprint, item); err != nil {
		return model.Policy{}, false, err
	}
	return item, false, tx.Commit()
}

func (s *Store) RecordDecision(ctx context.Context, decision model.RouteDecision, tenantID, scopeHash, callerID string, at time.Time) error {
	var modelID string
	if decision.Model != nil {
		modelID = decision.Model.ModelID
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO model_route_decisions(route_revision,tenant_id,policy_id,model_id,decision,reason,scope_hash,caller_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, decision.RouteRevision, tenantID, nullable(decision.PolicyID), nullable(modelID), decision.Decision, decision.Reason, scopeHash, callerID, formatTime(at))
	return err
}

func receipt[T any](ctx context.Context, tx *sql.Tx, operation, key, fingerprint string) (T, bool, error) {
	var response T
	var storedFingerprint, responseJSON string
	err := tx.QueryRowContext(ctx, `SELECT fingerprint,response_json FROM idempotency_receipts WHERE operation=? AND idempotency_key=?`, operation, key).Scan(&storedFingerprint, &responseJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return response, false, nil
	}
	if err != nil {
		return response, false, err
	}
	if storedFingerprint != fingerprint {
		return response, false, ErrConflict
	}
	if err := json.Unmarshal([]byte(responseJSON), &response); err != nil {
		return response, false, err
	}
	return response, true, nil
}

func saveReceipt(ctx context.Context, tx *sql.Tx, operation, key, fingerprint string, response any) error {
	content, err := json.Marshal(response)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO idempotency_receipts(operation,idempotency_key,fingerprint,response_json,created_at) VALUES(?,?,?,?,?)`, operation, key, fingerprint, string(content), formatTime(time.Now().UTC()))
	return err
}

func insertAudit(ctx context.Context, tx *sql.Tx, eventID, tenantID, resourceType, resourceID, event, callerID string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO model_audit_events(event_id,tenant_id,resource_type,resource_id,event,caller_id,created_at) VALUES(?,?,?,?,?,?,?)`, eventID, tenantID, resourceType, resourceID, event, callerID, formatTime(time.Now().UTC()))
	return err
}

func classifyConflict(err error) error {
	if err != nil && (strings.Contains(err.Error(), "UNIQUE constraint") || strings.Contains(err.Error(), "PRIMARY KEY")) {
		return ErrConflict
	}
	return err
}

func nullable(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func formatTime(value time.Time) string {
	return value.UTC().Format(time.RFC3339Nano)
}
