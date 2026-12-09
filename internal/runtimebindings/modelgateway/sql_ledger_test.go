package modelgateway

import (
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domainry/praxis-llm-gateway/internal/composition/databasehost"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestSQLLedgerMakesInvocationRequestIDSingleUse(t *testing.T) {
	ledger := openTestLedger(t)
	attempt := validAttempt()
	if err := ledger.Begin(t.Context(), attempt); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Begin(t.Context(), attempt); !errors.Is(err, domain.ErrInvocationInProgress) {
		t.Fatalf("duplicate Begin() error = %v", err)
	}
	conflict := attempt
	conflict.RouteRevision = "route-revision-2"
	if err := ledger.Begin(t.Context(), conflict); !errors.Is(err, domain.ErrInvocationConflict) {
		t.Fatalf("conflicting Begin() error = %v", err)
	}
	completion := validCompletion()
	if err := ledger.Complete(t.Context(), completion); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Complete(t.Context(), completion); err != nil {
		t.Fatalf("idempotent Complete() error = %v", err)
	}
	conflictingCompletion := completion
	conflictingCompletion.OutputTokens++
	if err := ledger.Complete(t.Context(), conflictingCompletion); !errors.Is(err, domain.ErrInvocationConflict) {
		t.Fatalf("conflicting Complete() error = %v", err)
	}
	if err := ledger.Begin(t.Context(), attempt); !errors.Is(err, domain.ErrInvocationCompleted) {
		t.Fatalf("completed Begin() error = %v", err)
	}
}

func TestSQLLedgerScopesSameRequestIDByTenant(t *testing.T) {
	ledger := openTestLedger(t)
	tenantA := validAttempt()
	tenantB := tenantA
	tenantB.TenantID = "tenant-b"
	tenantB.UserID = "user-b"
	tenantB.RuntimeID = "runtime-b"
	if err := ledger.Begin(t.Context(), tenantA); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Begin(t.Context(), tenantB); err != nil {
		t.Fatalf("tenant-local request ID was treated as global: %v", err)
	}
	completionA := validCompletion()
	completionB := completionA
	completionB.TenantID = "tenant-b"
	if err := ledger.Complete(t.Context(), completionA); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Complete(t.Context(), completionB); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	claimed, err := ledger.ClaimSettlements(t.Context(), "worker-a", now, time.Minute, 10)
	if err != nil || len(claimed) != 2 {
		t.Fatalf("claims=%#v error=%v", claimed, err)
	}
	seen := map[string]bool{}
	for _, envelope := range claimed {
		seen[envelope.Attempt.TenantID] = envelope.Completion.TenantID == envelope.Attempt.TenantID
	}
	if !seen["tenant-a"] || !seen["tenant-b"] {
		t.Fatalf("tenant-scoped envelopes=%#v", claimed)
	}
	if err := ledger.MarkSettlementSettled(t.Context(), "tenant-c", "request-1", "worker-a", now); !errors.Is(err, domain.ErrInvocationConflict) {
		t.Fatalf("cross-tenant worker acknowledgement error=%v", err)
	}
	if err := ledger.MarkSettlementSettled(t.Context(), "tenant-a", "request-1", "worker-a", now); err != nil {
		t.Fatal(err)
	}
	reclaimed, err := ledger.ClaimSettlements(t.Context(), "worker-b", now.Add(2*time.Minute), time.Minute, 10)
	if err != nil || len(reclaimed) != 1 || reclaimed[0].Attempt.TenantID != "tenant-b" {
		t.Fatalf("tenant-b claim after tenant-a acknowledgement=%#v error=%v", reclaimed, err)
	}
}

func TestSQLLedgerClaimsRetriesAndSettlesDurableOutbox(t *testing.T) {
	ledger := openTestLedger(t)
	if err := ledger.Begin(t.Context(), validAttempt()); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	claimed, err := ledger.ClaimSettlements(t.Context(), "worker-a", now, time.Minute, 10)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("in-flight invocation became deliverable: %#v error=%v", claimed, err)
	}
	if err := ledger.Complete(t.Context(), validCompletion()); err != nil {
		t.Fatal(err)
	}
	claimed, err = ledger.ClaimSettlements(t.Context(), "worker-a", now, time.Minute, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("first claim = %#v error=%v", claimed, err)
	}
	if !reflect.DeepEqual(claimed[0].Attempt, validAttempt()) || !reflect.DeepEqual(claimed[0].Completion, validCompletion()) || claimed[0].DeliveryAttempt != 1 {
		t.Fatalf("envelope = %#v", claimed[0])
	}
	claimed, err = ledger.ClaimSettlements(t.Context(), "worker-b", now.Add(30*time.Second), time.Minute, 10)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("leased claim = %#v error=%v", claimed, err)
	}
	if err := ledger.MarkSettlementRetry(t.Context(), "tenant-a", "request-1", "worker-b", "usage_unavailable", now.Add(2*time.Minute), now.Add(time.Minute)); !errors.Is(err, domain.ErrInvocationConflict) {
		t.Fatalf("wrong worker retry error = %v", err)
	}
	if err := ledger.MarkSettlementRetry(t.Context(), "tenant-a", "request-1", "worker-a", "usage_unavailable", now.Add(2*time.Minute), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	claimed, err = ledger.ClaimSettlements(t.Context(), "worker-b", now.Add(90*time.Second), time.Minute, 10)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("early retry claim = %#v error=%v", claimed, err)
	}
	claimed, err = ledger.ClaimSettlements(t.Context(), "worker-b", now.Add(2*time.Minute), time.Minute, 10)
	if err != nil || len(claimed) != 1 || claimed[0].DeliveryAttempt != 2 {
		t.Fatalf("retry claim = %#v error=%v", claimed, err)
	}
	if err := ledger.MarkSettlementSettled(t.Context(), "tenant-a", "request-1", "worker-b", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	claimed, err = ledger.ClaimSettlements(t.Context(), "worker-c", now.Add(10*time.Minute), time.Minute, 10)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("settled claim = %#v error=%v", claimed, err)
	}
}

func TestSQLLedgerReclaimsExpiredDeliveryLeaseOnce(t *testing.T) {
	ledger := openTestLedger(t)
	for index := 1; index <= 2; index++ {
		attempt := validAttempt()
		attempt.RequestID = "request-" + string(rune('0'+index))
		completion := validCompletion()
		completion.RequestID = attempt.RequestID
		if err := ledger.Begin(t.Context(), attempt); err != nil {
			t.Fatal(err)
		}
		if err := ledger.Complete(t.Context(), completion); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	first, err := ledger.ClaimSettlements(t.Context(), "crashed-worker", now, time.Minute, 1)
	if err != nil || len(first) != 1 {
		t.Fatalf("first claim=%#v error=%v", first, err)
	}

	var wait sync.WaitGroup
	results := make(chan []domain.SettlementEnvelope, 2)
	errorsChannel := make(chan error, 2)
	for _, worker := range []string{"worker-a", "worker-b"} {
		wait.Add(1)
		go func(worker string) {
			defer wait.Done()
			claimed, claimErr := ledger.ClaimSettlements(t.Context(), worker, now.Add(2*time.Minute), time.Minute, 10)
			results <- claimed
			errorsChannel <- claimErr
		}(worker)
	}
	wait.Wait()
	close(results)
	close(errorsChannel)
	for claimErr := range errorsChannel {
		if claimErr != nil {
			t.Fatal(claimErr)
		}
	}
	seen := map[string]int{}
	for result := range results {
		for _, envelope := range result {
			seen[envelope.Attempt.RequestID]++
		}
	}
	if len(seen) != 2 || seen[first[0].Attempt.RequestID] != 1 {
		t.Fatalf("claimed requests = %#v", seen)
	}
	for requestID, count := range seen {
		if count != 1 {
			t.Fatalf("request %q claimed %d times", requestID, count)
		}
	}
}

func TestSQLLedgerDeadLettersTerminalSettlementFailure(t *testing.T) {
	ledger := openTestLedger(t)
	if err := ledger.Begin(t.Context(), validAttempt()); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Complete(t.Context(), validCompletion()); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	claimed, err := ledger.ClaimSettlements(t.Context(), "worker-a", now, time.Minute, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claimed=%#v error=%v", claimed, err)
	}
	if err := ledger.MarkSettlementFailed(t.Context(), "tenant-a", "request-1", "worker-b", "usage_conflict", now); !errors.Is(err, domain.ErrInvocationConflict) {
		t.Fatalf("wrong worker failure error=%v", err)
	}
	if err := ledger.MarkSettlementFailed(t.Context(), "tenant-a", "request-1", "worker-a", "usage_conflict", now); err != nil {
		t.Fatal(err)
	}
	claimed, err = ledger.ClaimSettlements(t.Context(), "worker-b", now.Add(10*time.Minute), time.Minute, 10)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("dead letter was reclaimed: claimed=%#v error=%v", claimed, err)
	}
}

func TestSQLLedgerRejectsInvalidAdmissionDigestAndInvalidCompletion(t *testing.T) {
	ledger := openTestLedger(t)
	attempt := validAttempt()
	attempt.AdmissionDigest = "raw-usage-token"
	if err := ledger.Begin(t.Context(), attempt); !errors.Is(err, domain.ErrInvalidRequest) {
		t.Fatalf("raw scope proof error = %v", err)
	}
	if err := ledger.Begin(t.Context(), validAttempt()); err != nil {
		t.Fatal(err)
	}
	completion := validCompletion()
	completion.UsageTrusted = false
	if err := ledger.Complete(t.Context(), completion); !errors.Is(err, domain.ErrInvalidRequest) {
		t.Fatalf("untrusted success completion error = %v", err)
	}
}

func TestSQLLedgerPersistsStreamingAttemptAndCompletion(t *testing.T) {
	ledger := openTestLedger(t)
	attempt := validAttempt()
	attempt.Streaming = true
	completion := validCompletion()
	completion.Streaming = true
	completion.StreamStarted = true
	completion.StreamCompleted = true
	if err := ledger.Begin(t.Context(), attempt); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Complete(t.Context(), completion); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	claimed, err := ledger.ClaimSettlements(t.Context(), "worker-a", now, time.Minute, 1)
	if err != nil || len(claimed) != 1 || !reflect.DeepEqual(claimed[0].Attempt, attempt) || !reflect.DeepEqual(claimed[0].Completion, completion) {
		t.Fatalf("streaming envelope=%#v error=%v", claimed, err)
	}
}

func openTestLedger(t *testing.T) *SQLLedger {
	t.Helper()
	host, err := databasehost.Open(t.Context(), databasehost.Config{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "gateway.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	coordinator, err := databasehost.NewMigrationCoordinator(host)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyMigrations(t.Context(), coordinator, host.Database(), host.Profile(), host.Renderer()); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewSQLLedger(host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		t.Fatal(err)
	}
	ledger.clock = func() time.Time {
		return time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	}
	return ledger
}

func validAttempt() domain.InvocationAttempt {
	return domain.InvocationAttempt{
		RequestID: "request-1", TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a",
		AuthorizationRevision: "auth-revision-1", RouteKey: "route-a", RouteRevision: "route-revision-1",
		ConnectionKey: "connection-a", ConnectionRevision: "connection-revision-1", PricingRevision: "pricing-revision-1",
		Protocol: domain.ProtocolOpenAIResponses, Provider: "openai", Model: "gpt-5", RequestedOutputTokens: 256,
		AdmissionDigest: strings.Repeat("a", 64),
	}
}

func validCompletion() domain.InvocationCompletion {
	return domain.InvocationCompletion{
		TenantID: "tenant-a", RequestID: "request-1", ReachedProvider: true, HTTPStatus: 200, InputTokens: 10, OutputTokens: 20,
		CacheReadTokens: 3, CacheCreationTokens: 0, UsageSource: "provider_response", UsageTrusted: true,
		ProviderReference: "provider-request-1", Outcome: "success", DurationMillis: 100,
		OccurredAt: time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC),
	}
}
