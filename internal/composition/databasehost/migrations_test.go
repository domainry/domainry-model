package databasehost

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrationCoordinatorAppliesOnceAndRejectsChecksumDrift(t *testing.T) {
	host, err := Open(t.Context(), Config{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "gateway.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	coordinator, err := NewMigrationCoordinator(host)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	apply := func(context.Context) error {
		calls++
		return nil
	}
	if err := coordinator.ApplyOwnedMigration(t.Context(), "modelgateway", 1, "baseline", "checksum-1", apply); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.ApplyOwnedMigration(t.Context(), "modelgateway", 1, "baseline", "checksum-1", apply); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("apply calls = %d", calls)
	}
	if err := coordinator.ApplyOwnedMigration(t.Context(), "modelgateway", 1, "baseline", "checksum-2", apply); err == nil || !strings.Contains(err.Error(), "checksum_drift") {
		t.Fatalf("checksum drift error = %v", err)
	}
}

func TestMigrationCoordinatorLeavesFailedMigrationDirty(t *testing.T) {
	host, err := Open(t.Context(), Config{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "gateway.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	coordinator, _ := NewMigrationCoordinator(host)
	if err := coordinator.ApplyOwnedMigration(t.Context(), "modelgateway", 1, "baseline", "checksum-1", func(context.Context) error {
		return errors.New("do not expose this database error")
	}); err == nil || strings.Contains(err.Error(), "do not expose") {
		t.Fatalf("migration failure error = %v", err)
	}
	if err := coordinator.ApplyOwnedMigration(t.Context(), "modelgateway", 1, "baseline", "checksum-1", func(context.Context) error { return nil }); err == nil || !strings.Contains(err.Error(), "migration.dirty") {
		t.Fatalf("dirty migration error = %v", err)
	}
}
