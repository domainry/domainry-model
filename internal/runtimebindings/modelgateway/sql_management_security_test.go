package modelgateway

import (
	"strings"
	"testing"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestSQLManagementSecurityAuditStoresOnlyLowSensitivityFields(t *testing.T) {
	host, _ := openTestRouteResolver(t)
	audit, err := NewSQLManagementSecurityAudit(host.Database(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	event := domain.ManagementSecurityEvent{
		EventID: strings.Repeat("a", 64), Event: domain.ManagementSecurityEventRejected,
		TenantID: "tenant-a", UserID: "user-a", AuthorizationRevision: "revision-a",
		EndpointPolicy: "route.publish", Method: "POST", Reason: "cors_denied",
		OriginDigest: strings.Repeat("b", 64), OccurredAt: time.Unix(10, 0).UTC(),
	}
	if err := audit.RecordManagementSecurityEvent(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	if err := audit.RecordManagementSecurityEvent(t.Context(), event); err != nil {
		t.Fatalf("idempotent event replay failed: %v", err)
	}
	var count int
	if err := host.Database().QueryRowContext(t.Context(), "SELECT COUNT(*) FROM model_management_security_events WHERE tenant_id = ? AND event_id = ?", event.TenantID, event.EventID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("event count = %d", count)
	}
	rows, err := host.Database().QueryContext(t.Context(), "PRAGMA table_info(model_management_security_events)")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var ordinal, notNull, primaryKey int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&ordinal, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"token", "credential", "secret", "prompt", "output", "request_body", "response_body", "cookie"} {
			if strings.Contains(strings.ToLower(name), forbidden) {
				t.Fatalf("security audit schema contains forbidden column %q", name)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}
