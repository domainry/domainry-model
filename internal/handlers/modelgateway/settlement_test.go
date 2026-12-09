package modelgateway

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestDispatchSettlementsSettlesRetriesAndDeadLettersWithoutRawErrors(t *testing.T) {
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	queue := &settlementQueueStub{envelopes: []domain.SettlementEnvelope{
		settlementEnvelope("request-success", 1),
		settlementEnvelope("request-retry", 1),
		settlementEnvelope("request-terminal", 1),
		settlementEnvelope("request-unknown", 2),
		settlementEnvelope("request-invalid", 1),
	}}
	queue.envelopes[4].Completion.RequestID = "different-request"
	settler := &usageSettlerStub{errors: map[string]error{
		"request-retry":    settlementDeliveryError{class: "usage_rate_limited", retryable: true},
		"request-terminal": settlementDeliveryError{class: "usage_conflict", retryable: false},
		"request-unknown":  errors.New("Authorization: Bearer must-not-leak"),
	}}
	result, err := DispatchSettlements(t.Context(), queue, settler, fixedClock{now: now}, SettlementDispatchConfig{
		WorkerID: "worker-a", Lease: time.Minute, Limit: 10, RetryBase: 2 * time.Minute, MaxRetryDelay: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result != (SettlementDispatchResult{Claimed: 5, Settled: 1, Retried: 2, Failed: 2}) {
		t.Fatalf("result=%#v", result)
	}
	if len(queue.settled) != 1 || queue.settled[0] != "tenant-a/request-success" {
		t.Fatalf("settled=%#v", queue.settled)
	}
	if queue.retries["tenant-a/request-retry"].class != "usage_rate_limited" || !queue.retries["tenant-a/request-retry"].availableAt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("retry=%#v", queue.retries["tenant-a/request-retry"])
	}
	if queue.retries["tenant-a/request-unknown"].class != "usage_unavailable" || !queue.retries["tenant-a/request-unknown"].availableAt.Equal(now.Add(4*time.Minute)) {
		t.Fatalf("unknown retry=%#v", queue.retries["tenant-a/request-unknown"])
	}
	for _, record := range queue.retries {
		if strings.Contains(record.class, "Bearer") || strings.Contains(record.class, "must-not-leak") {
			t.Fatalf("raw error leaked into retry: %#v", record)
		}
	}
	if queue.failed["tenant-a/request-terminal"] != "usage_conflict" || queue.failed["tenant-a/request-invalid"] != "invalid_settlement_envelope" {
		t.Fatalf("failed=%#v", queue.failed)
	}
}

type settlementDeliveryError struct {
	class     string
	retryable bool
}

func (value settlementDeliveryError) Error() string                { return "settlement delivery failed" }
func (value settlementDeliveryError) SettlementErrorClass() string { return value.class }
func (value settlementDeliveryError) Retryable() bool              { return value.retryable }

type settlementRetry struct {
	class       string
	availableAt time.Time
}

type settlementQueueStub struct {
	envelopes []domain.SettlementEnvelope
	settled   []string
	retries   map[string]settlementRetry
	failed    map[string]string
}

func (queue *settlementQueueStub) ClaimSettlements(_ context.Context, _ string, _ time.Time, _ time.Duration, _ int) ([]domain.SettlementEnvelope, error) {
	return append([]domain.SettlementEnvelope(nil), queue.envelopes...), nil
}

func (queue *settlementQueueStub) MarkSettlementSettled(_ context.Context, tenantID, requestID, _ string, _ time.Time) error {
	queue.settled = append(queue.settled, tenantID+"/"+requestID)
	return nil
}

func (queue *settlementQueueStub) MarkSettlementRetry(_ context.Context, tenantID, requestID, _ string, class string, availableAt, _ time.Time) error {
	if queue.retries == nil {
		queue.retries = map[string]settlementRetry{}
	}
	queue.retries[tenantID+"/"+requestID] = settlementRetry{class: class, availableAt: availableAt}
	return nil
}

func (queue *settlementQueueStub) MarkSettlementFailed(_ context.Context, tenantID, requestID, _ string, class string, _ time.Time) error {
	if queue.failed == nil {
		queue.failed = map[string]string{}
	}
	queue.failed[tenantID+"/"+requestID] = class
	return nil
}

type usageSettlerStub struct {
	errors map[string]error
}

func (settler *usageSettlerStub) Settle(_ context.Context, evidence domain.SettlementEvidence) error {
	return settler.errors[evidence.RequestID]
}

func settlementEnvelope(requestID string, deliveryAttempt int64) domain.SettlementEnvelope {
	return domain.SettlementEnvelope{
		Attempt: domain.InvocationAttempt{
			RequestID: requestID, TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a",
			AuthorizationRevision: "auth-a", RouteKey: "route-a", RouteRevision: "route-revision-a",
			ConnectionKey: "connection-a", ConnectionRevision: "connection-revision-a", PricingRevision: "pricing-a",
			Protocol: domain.ProtocolOpenAIResponses, Provider: "openai", Model: "gpt-5", RequestedOutputTokens: 256,
			AdmissionDigest: strings.Repeat("a", 64),
		},
		Completion: domain.InvocationCompletion{
			TenantID: "tenant-a", RequestID: requestID, ReachedProvider: true, HTTPStatus: 200, InputTokens: 10, OutputTokens: 20,
			UsageSource: "provider_response", UsageTrusted: true, Outcome: "success", DurationMillis: 100,
			OccurredAt: time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC),
		},
		DeliveryAttempt: deliveryAttempt,
	}
}
