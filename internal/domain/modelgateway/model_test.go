package modelgateway

import (
	"strings"
	"testing"
	"time"
)

func TestSettlementEnvelopeProducesCompleteUsageEvidence(t *testing.T) {
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	envelope := SettlementEnvelope{
		Attempt: InvocationAttempt{
			RequestID: "request-a", TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a",
			AuthorizationRevision: "auth-a", RouteKey: "route-a", RouteRevision: "route-revision-a",
			ConnectionKey: "connection-a", ConnectionRevision: "connection-revision-a", PricingRevision: "pricing-a",
			Protocol: ProtocolOpenAIResponses, Provider: "openai", Model: "gpt-5", RequestedOutputTokens: 256,
			AdmissionDigest: strings.Repeat("a", 64),
		},
		Completion: InvocationCompletion{
			TenantID: "tenant-a", RequestID: "request-a", ReachedProvider: true, HTTPStatus: 200, InputTokens: 10, OutputTokens: 20,
			CacheReadTokens: 3, UsageSource: "provider_response", UsageTrusted: true,
			ProviderReference: "provider-request-a", Outcome: "success", FirstTokenMillis: 20, DurationMillis: 100, OccurredAt: now,
		},
	}
	evidence, err := envelope.Evidence()
	if err != nil {
		t.Fatal(err)
	}
	if evidence.TenantID != "tenant-a" || evidence.RequestID != "request-a" || evidence.RouteRevision != "route-revision-a" ||
		evidence.ConnectionRevision != "connection-revision-a" || evidence.PricingRevision != "pricing-a" ||
		evidence.Provider != "openai" || evidence.ProviderModel != "gpt-5" || !evidence.ReachedProvider ||
		evidence.UsageSource != "provider_response" || !evidence.UsageTrusted || evidence.InputTokens != 10 ||
		evidence.OutputTokens != 20 || evidence.CacheReadTokens != 3 || evidence.HTTPStatus != 200 ||
		evidence.ProviderReference != "provider-request-a" || evidence.FirstTokenMillis != 20 ||
		evidence.DurationMillis != 100 || !evidence.OccurredAt.Equal(now) {
		t.Fatalf("evidence=%#v", evidence)
	}

	envelope.Completion.RequestID = "request-b"
	if _, err := envelope.Evidence(); err != ErrInvalidRequest {
		t.Fatalf("mismatched request error=%v", err)
	}
	envelope.Completion.RequestID = "request-a"
	envelope.Completion.TenantID = "tenant-b"
	if _, err := envelope.Evidence(); err != ErrInvalidRequest {
		t.Fatalf("mismatched tenant error=%v", err)
	}
}

func TestCompletionDistinguishesNotReachedFromUntrustedProviderAttempt(t *testing.T) {
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	notReached := InvocationCompletion{
		TenantID: "tenant-a", RequestID: "request-a", UsageSource: "not_reached", Outcome: "failed",
		ErrorClass: "credential_unavailable", OccurredAt: now,
	}
	if err := notReached.Validate(); err != nil {
		t.Fatal(err)
	}
	tampered := notReached
	tampered.OutputTokens = 1
	if err := tampered.Validate(); err != ErrInvalidRequest {
		t.Fatalf("not-reached tokens error=%v", err)
	}

	reached := InvocationCompletion{
		TenantID: "tenant-a", RequestID: "request-b", ReachedProvider: true, UsageSource: "unavailable", Outcome: "failed",
		ErrorClass: "provider_timeout", DurationMillis: 500, OccurredAt: now,
	}
	if err := reached.Validate(); err != nil {
		t.Fatal(err)
	}
	reached.UsageTrusted = true
	if err := reached.Validate(); err != ErrInvalidRequest {
		t.Fatalf("unavailable usage trusted error=%v", err)
	}
}

func TestUsageAdmissionIsDigestNotAccountOrGrant(t *testing.T) {
	admission := UsageAdmission{
		RequestID: "request-a", Allowed: true, Reason: "allowed", AdmissionDigest: strings.Repeat("a", 64),
	}
	if err := admission.Validate("request-a"); err != nil {
		t.Fatal(err)
	}
	admission.AdmissionDigest = "opaque-grant-token"
	if err := admission.Validate("request-a"); err != ErrForbidden {
		t.Fatalf("opaque grant accepted: %v", err)
	}
}

func TestStreamingCompletionRequiresMatchingTerminalEvidence(t *testing.T) {
	now := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
	completion := InvocationCompletion{
		TenantID: "tenant-a", RequestID: "request-a", ReachedProvider: true, HTTPStatus: 200,
		InputTokens: 10, OutputTokens: 20, UsageSource: "provider_response", UsageTrusted: true,
		Outcome: "success", Streaming: true, StreamStarted: true, OccurredAt: now,
	}
	if err := completion.Validate(); err != ErrInvalidRequest {
		t.Fatalf("unterminated streaming success error=%v", err)
	}
	completion.StreamCompleted = true
	if err := completion.Validate(); err != nil {
		t.Fatal(err)
	}
	completion.Outcome = "failed"
	completion.ErrorClass = "provider_stream_interrupted"
	completion.UsageSource = "unavailable"
	completion.UsageTrusted = false
	completion.StreamCompleted = false
	if err := completion.Validate(); err != nil {
		t.Fatalf("interrupted stream evidence error=%v", err)
	}

	envelope := SettlementEnvelope{
		Attempt: InvocationAttempt{
			RequestID: "request-a", TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a",
			AuthorizationRevision: "auth-a", RouteKey: "route-a", RouteRevision: "route-revision-a",
			ConnectionKey: "connection-a", ConnectionRevision: "connection-revision-a", PricingRevision: "pricing-a",
			Protocol: ProtocolOpenAIResponses, Provider: "openai", Model: "gpt-5", RequestedOutputTokens: 256,
			AdmissionDigest: strings.Repeat("a", 64), Streaming: false,
		},
		Completion: completion,
	}
	if _, err := envelope.Evidence(); err != ErrInvalidRequest {
		t.Fatalf("streaming mode mismatch error=%v", err)
	}
}
