package modelgateway

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestInvokeKeepsCredentialServerSideAndPersistsAttemptBeforeProvider(t *testing.T) {
	sequence := []string{}
	routes := &routeStub{sequence: &sequence, decision: validRoute()}
	candidate := validContextCandidate()
	meter := &meterStub{sequence: &sequence, facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256, Contexts: []domain.ContextCandidate{candidate}}}
	usage := &usageStub{sequence: &sequence, admission: allowedAdmission()}
	ledger := &ledgerStub{sequence: &sequence}
	secrets := &secretStub{sequence: &sequence}
	transport := &transportStub{sequence: &sequence, result: domain.ProviderResult{
		ReachedProvider: true, HTTPStatus: 200, InputTokens: 10, OutputTokens: 20,
		UsageSource: "provider_response", UsageTrusted: true, ProviderReference: "provider-request", DurationMillis: 20,
	}}
	service := mustService(t, routes, meter, usage, ledger, secrets, transport)

	result, err := service.Invoke(t.Context(), validInput())
	if err != nil {
		t.Fatalf("Invoke() error = %v", err)
	}
	if result.HTTPStatus != 200 || !result.UsageTrusted {
		t.Fatalf("result = %#v", result)
	}
	wantOrder := []string{"resolve", "meter", "context", "admit", "begin", "limit", "secret", "forward", "complete", "release"}
	if !reflect.DeepEqual(sequence, wantOrder) {
		t.Fatalf("order = %v, want %v", sequence, wantOrder)
	}
	if transport.credential != "provider-secret" {
		t.Fatalf("transport credential = %q", transport.credential)
	}
	if !bytes.Contains(transport.body, []byte(`"model":"gpt-5"`)) || bytes.Contains(transport.body, []byte(`"model":"primary"`)) {
		t.Fatalf("provider body did not bind the server-owned model: %s", transport.body)
	}
	if secrets.value == nil || !secrets.value.Destroyed() {
		t.Fatal("provider credential was not destroyed")
	}
	if ledger.attempt.TenantID != "tenant-a" || ledger.attempt.UserID != "user-a" || ledger.attempt.RuntimeID != "runtime-a" || ledger.attempt.RouteRevision != "route-rev-1" || ledger.attempt.ConnectionRevision != "connection-rev-1" || ledger.attempt.PricingRevision != "pricing-rev-1" || ledger.attempt.Provider != "openai" || ledger.attempt.AdmissionDigest != strings.Repeat("a", 64) {
		t.Fatalf("attempt scope = %#v", ledger.attempt)
	}
	if usage.request.Provider != "openai" || usage.request.ProviderModel != "gpt-5" || usage.request.Pricing.PricingRevision != "pricing-rev-1" {
		t.Fatalf("usage admission request = %#v", usage.request)
	}
	if service.contexts.(*contextStub).request != (domain.ContextAdmissionRequest{
		TenantID: "tenant-a", RuntimeID: "runtime-a", WorkspaceID: "workspace-a", RequestID: "request-1",
		RouteKey: "primary", RouteRevision: "route-rev-1", Candidate: candidate,
	}) {
		t.Fatalf("context admission request = %#v", service.contexts.(*contextStub).request)
	}
	if secrets.request.UserID != "user-a" || secrets.request.RuntimeID != "runtime-a" || secrets.request.WorkspaceID != "workspace-a" ||
		secrets.request.GrantID != "grant-1" || secrets.request.RouteKey != "primary" || secrets.request.RouteRevision != "route-rev-1" ||
		secrets.request.ConnectionKey != "connection-1" || secrets.request.ConnectionRevision != "connection-rev-1" ||
		secrets.request.Purpose != "native_model_provider" {
		t.Fatalf("secret use scope = %#v", secrets.request)
	}
	if ledger.completion.ProviderReference != "provider-request" || !ledger.completion.UsageTrusted {
		t.Fatalf("completion = %#v", ledger.completion)
	}
}

func TestInvokeRejectsUntrustedContextBeforeUsageLedgerSecretAndProvider(t *testing.T) {
	for _, test := range []struct {
		name      string
		admission domain.ContextAdmission
		err       error
	}{
		{name: "guard unavailable", err: errors.New("guard unavailable")},
		{name: "guard denied", admission: domain.ContextAdmission{ContextID: validContextCandidate().ContextID, Source: domain.ContextToolResult, ContextDigest: validContextCandidate().Digest, Verdict: "block"}},
		{name: "response binding mismatch", admission: domain.ContextAdmission{ContextID: validContextCandidate().ContextID, Source: domain.ContextToolResult, ContextDigest: strings.Repeat("b", 64), Allowed: true, Verdict: "allow"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			sequence := []string{}
			contexts := &contextStub{sequence: &sequence, admission: test.admission, err: test.err}
			service := mustService(t,
				&routeStub{sequence: &sequence, decision: validRoute()},
				&meterStub{sequence: &sequence, facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256, Contexts: []domain.ContextCandidate{validContextCandidate()}}},
				&usageStub{sequence: &sequence}, &ledgerStub{sequence: &sequence},
				&secretStub{sequence: &sequence}, &transportStub{sequence: &sequence},
			)
			service.contexts = contexts
			if _, err := service.Invoke(t.Context(), validInput()); !errors.Is(err, domain.ErrContextRejected) {
				t.Fatalf("Invoke() error=%v", err)
			}
			if !reflect.DeepEqual(sequence, []string{"resolve", "meter", "context"}) {
				t.Fatalf("calls=%v", sequence)
			}
		})
	}
}

func TestInvokeRejectsCrossTenantRouteBeforeMeterUsageAndSecret(t *testing.T) {
	sequence := []string{}
	route := validRoute()
	route.TenantID = "tenant-b"
	service := mustService(t,
		&routeStub{sequence: &sequence, decision: route},
		&meterStub{sequence: &sequence},
		&usageStub{sequence: &sequence},
		&ledgerStub{sequence: &sequence},
		&secretStub{sequence: &sequence},
		&transportStub{sequence: &sequence},
	)

	_, err := service.Invoke(t.Context(), validInput())
	if !errors.Is(err, domain.ErrRouteUnavailable) {
		t.Fatalf("Invoke() error = %v", err)
	}
	if !reflect.DeepEqual(sequence, []string{"resolve"}) {
		t.Fatalf("unexpected calls = %v", sequence)
	}
}

func TestInvokeRejectsUnboundWorkspaceBeforeRouteUsageSecretAndProvider(t *testing.T) {
	sequence := []string{}
	service := mustService(
		t,
		&routeStub{sequence: &sequence, decision: validRoute()},
		&meterStub{sequence: &sequence},
		&usageStub{sequence: &sequence},
		&ledgerStub{sequence: &sequence},
		&secretStub{sequence: &sequence},
		&transportStub{sequence: &sequence},
	)
	service.workspaces = workspaceAuthorizerStub{err: domain.ErrForbidden}

	if _, err := service.Invoke(t.Context(), validInput()); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("Invoke() error=%v", err)
	}
	if len(sequence) != 0 {
		t.Fatalf("unexpected calls=%v", sequence)
	}
}

func TestInvokeRejectsCredentialSmugglingBeforeRouteLookup(t *testing.T) {
	sequence := []string{}
	service := mustService(t,
		&routeStub{sequence: &sequence, decision: validRoute()},
		&meterStub{sequence: &sequence},
		&usageStub{sequence: &sequence},
		&ledgerStub{sequence: &sequence},
		&secretStub{sequence: &sequence},
		&transportStub{sequence: &sequence},
	)
	input := validInput()
	input.Headers["Authorization"] = []string{"Bearer runtime-secret"}

	_, err := service.Invoke(t.Context(), input)
	if !errors.Is(err, domain.ErrInvalidRequest) {
		t.Fatalf("Invoke() error = %v", err)
	}
	if len(sequence) != 0 {
		t.Fatalf("unexpected calls = %v", sequence)
	}
}

func TestInvokeRejectsAmbiguousContentTypeBeforeRouteLookup(t *testing.T) {
	for name, values := range map[string][]string{
		"missing":   nil,
		"duplicate": {"application/json", "application/json"},
		"non json":  {"text/plain"},
		"parameter": {"application/json; charset=utf-8"},
	} {
		t.Run(name, func(t *testing.T) {
			sequence := []string{}
			service := mustService(t,
				&routeStub{sequence: &sequence, decision: validRoute()},
				&meterStub{sequence: &sequence},
				&usageStub{sequence: &sequence},
				&ledgerStub{sequence: &sequence},
				&secretStub{sequence: &sequence},
				&transportStub{sequence: &sequence},
			)
			input := validInput()
			if values == nil {
				delete(input.Headers, "Content-Type")
			} else {
				input.Headers["Content-Type"] = values
			}
			_, err := service.Invoke(t.Context(), input)
			if !errors.Is(err, domain.ErrInvalidRequest) || len(sequence) != 0 {
				t.Fatalf("error=%v calls=%v", err, sequence)
			}
		})
	}
}

func TestInvokeRejectsMetadataAndPrivateUpstreams(t *testing.T) {
	for _, upstream := range []string{
		"https://169.254.169.254/latest/meta-data",
		"https://127.0.0.1/v1",
		"https://10.0.0.1/v1",
		"https://localhost/v1",
		"https://user:password@provider.example/v1",
	} {
		t.Run(upstream, func(t *testing.T) {
			sequence := []string{}
			route := validRoute()
			route.Upstream = upstream
			service := mustService(t,
				&routeStub{sequence: &sequence, decision: route},
				&meterStub{sequence: &sequence},
				&usageStub{sequence: &sequence},
				&ledgerStub{sequence: &sequence},
				&secretStub{sequence: &sequence},
				&transportStub{sequence: &sequence},
			)
			_, err := service.Invoke(t.Context(), validInput())
			if !errors.Is(err, domain.ErrRouteUnavailable) {
				t.Fatalf("Invoke() error = %v", err)
			}
			if !reflect.DeepEqual(sequence, []string{"resolve"}) {
				t.Fatalf("unexpected calls = %v", sequence)
			}
		})
	}
}

func TestInvokeDoesNotUseCredentialWhenUsageDenies(t *testing.T) {
	sequence := []string{}
	usageErr := errors.New("budget exceeded")
	service := mustService(t,
		&routeStub{sequence: &sequence, decision: validRoute()},
		&meterStub{sequence: &sequence, facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256}},
		&usageStub{sequence: &sequence, err: usageErr},
		&ledgerStub{sequence: &sequence},
		&secretStub{sequence: &sequence},
		&transportStub{sequence: &sequence},
	)

	_, err := service.Invoke(t.Context(), validInput())
	if !errors.Is(err, usageErr) {
		t.Fatalf("Invoke() error = %v", err)
	}
	if !reflect.DeepEqual(sequence, []string{"resolve", "meter", "admit"}) {
		t.Fatalf("unexpected calls = %v", sequence)
	}
}

func TestInvokeRejectsOutputAndExecutionLimitsBeforeAdmission(t *testing.T) {
	for _, test := range []struct {
		name   string
		route  domain.RouteDecision
		facts  domain.RequestFacts
		called []string
		err    error
	}{
		{
			name: "requested output exceeds route", route: validRoute(),
			facts: domain.RequestFacts{Model: "primary", RequestedTokens: 4097}, called: []string{"resolve", "meter"}, err: domain.ErrInvalidRequest,
		},
		{
			name: "route has no distributed rate limit", route: func() domain.RouteDecision {
				route := validRoute()
				route.MaxRequestsPerMinute = 0
				return route
			}(),
			facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256}, called: []string{"resolve"}, err: domain.ErrRouteUnavailable,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			sequence := []string{}
			service := mustService(t,
				&routeStub{sequence: &sequence, decision: test.route},
				&meterStub{sequence: &sequence, facts: test.facts},
				&usageStub{sequence: &sequence}, &ledgerStub{sequence: &sequence},
				&secretStub{sequence: &sequence}, &transportStub{sequence: &sequence},
			)
			if _, err := service.Invoke(t.Context(), validInput()); !errors.Is(err, test.err) {
				t.Fatalf("Invoke() error=%v", err)
			}
			if !reflect.DeepEqual(sequence, test.called) {
				t.Fatalf("calls=%v want=%v", sequence, test.called)
			}
		})
	}
}

func TestInvokeRecordsProviderFailureAndDestroysCredential(t *testing.T) {
	sequence := []string{}
	providerErr := errors.New("provider unavailable")
	ledger := &ledgerStub{sequence: &sequence}
	secrets := &secretStub{sequence: &sequence}
	service := mustService(t,
		&routeStub{sequence: &sequence, decision: validRoute()},
		&meterStub{sequence: &sequence, facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256}},
		&usageStub{sequence: &sequence, admission: allowedAdmission()},
		ledger,
		secrets,
		&transportStub{sequence: &sequence, result: domain.ProviderResult{ReachedProvider: true, UsageSource: "unavailable", DurationMillis: 30}, err: providerErr},
	)

	_, err := service.Invoke(t.Context(), validInput())
	if !errors.Is(err, providerErr) {
		t.Fatalf("Invoke() error = %v", err)
	}
	if ledger.completion.Outcome != "failed" || ledger.completion.ErrorClass != "provider_failure" || !ledger.completion.ReachedProvider || ledger.completion.UsageSource != "unavailable" {
		t.Fatalf("completion = %#v", ledger.completion)
	}
	if secrets.value == nil || !secrets.value.Destroyed() {
		t.Fatal("provider credential was not destroyed after failure")
	}
}

func TestInvokeRecordsStableProviderFailureEvidence(t *testing.T) {
	tests := []struct {
		name       string
		context    func() (context.Context, context.CancelFunc)
		result     domain.ProviderResult
		err        error
		errorClass string
	}{
		{
			name: "canceled", context: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx, func() {}
			},
			result: domain.ProviderResult{ReachedProvider: true, UsageSource: "unavailable"}, err: domain.ErrProviderUnavailable,
			errorClass: "provider_canceled",
		},
		{
			name: "timeout", context: func() (context.Context, context.CancelFunc) {
				return context.WithDeadline(context.Background(), time.Date(2026, time.December, 7, 0, 0, 0, 0, time.UTC))
			},
			result: domain.ProviderResult{ReachedProvider: true, UsageSource: "unavailable"}, err: domain.ErrProviderUnavailable,
			errorClass: "provider_timeout",
		},
		{
			name: "non-2xx", context: func() (context.Context, context.CancelFunc) {
				return context.Background(), func() {}
			},
			result: domain.ProviderResult{ReachedProvider: true, HTTPStatus: 429, UsageSource: "unavailable", ProviderReference: "provider-request"},
			err:    domain.ErrProviderRejected, errorClass: "provider_rejected",
		},
		{
			name: "invalid response", context: func() (context.Context, context.CancelFunc) {
				return context.Background(), func() {}
			},
			result: domain.ProviderResult{ReachedProvider: true, HTTPStatus: 200, UsageSource: "unavailable"},
			err:    domain.ErrProviderResponse, errorClass: "provider_response_invalid",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sequence := []string{}
			ledger := &ledgerStub{sequence: &sequence}
			service := mustService(t,
				&routeStub{sequence: &sequence, decision: validRoute()},
				&meterStub{sequence: &sequence, facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256}},
				&usageStub{sequence: &sequence, admission: allowedAdmission()},
				ledger, &secretStub{sequence: &sequence}, &transportStub{sequence: &sequence, result: test.result, err: test.err},
			)
			ctx, cancel := test.context()
			defer cancel()
			if _, err := service.Invoke(ctx, validInput()); !errors.Is(err, test.err) {
				t.Fatalf("Invoke() error=%v", err)
			}
			completion := ledger.completion
			if completion.Outcome != "failed" || completion.ErrorClass != test.errorClass || !completion.ReachedProvider ||
				completion.UsageSource != "unavailable" || completion.UsageTrusted || completion.OccurredAt.IsZero() {
				t.Fatalf("completion=%#v", completion)
			}
			if ledger.completeContextErr != nil {
				t.Fatalf("completion used canceled provider context: %v", ledger.completeContextErr)
			}
		})
	}
}

func TestInvokeRecordsCredentialFailureAsNotReached(t *testing.T) {
	sequence := []string{}
	ledger := &ledgerStub{sequence: &sequence}
	service := mustService(t,
		&routeStub{sequence: &sequence, decision: validRoute()},
		&meterStub{sequence: &sequence, facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256}},
		&usageStub{sequence: &sequence, admission: allowedAdmission()},
		ledger, &secretStub{sequence: &sequence, err: domain.ErrCredentialUnavailable}, &transportStub{sequence: &sequence},
	)
	if _, err := service.Invoke(t.Context(), validInput()); !errors.Is(err, domain.ErrCredentialUnavailable) {
		t.Fatalf("Invoke() error=%v", err)
	}
	completion := ledger.completion
	if completion.Outcome != "failed" || completion.ErrorClass != "credential_unavailable" || completion.ReachedProvider ||
		completion.UsageSource != "not_reached" || completion.HTTPStatus != 0 || completion.UsageTrusted || completion.OccurredAt.IsZero() {
		t.Fatalf("completion=%#v", completion)
	}
	if !reflect.DeepEqual(sequence, []string{"resolve", "meter", "admit", "begin", "limit", "secret", "complete", "release"}) {
		t.Fatalf("unexpected calls=%v", sequence)
	}
}

func TestInvokeRecordsDistributedLimitDenialBeforeSecretUse(t *testing.T) {
	for _, test := range []struct {
		name       string
		err        error
		errorClass string
	}{
		{name: "rate", err: domain.ErrInvocationRateLimited, errorClass: "gateway_rate_limited"},
		{name: "concurrency", err: domain.ErrInvocationConcurrency, errorClass: "gateway_concurrency_limited"},
		{name: "state unavailable", err: domain.ErrInvocationLimitState, errorClass: "gateway_limit_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			sequence := []string{}
			ledger := &ledgerStub{sequence: &sequence}
			service := mustService(t,
				&routeStub{sequence: &sequence, decision: validRoute()},
				&meterStub{sequence: &sequence, facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256}},
				&usageStub{sequence: &sequence, admission: allowedAdmission()},
				ledger, &secretStub{sequence: &sequence}, &transportStub{sequence: &sequence},
			)
			service.limiter = &limiterStub{sequence: &sequence, acquireErr: test.err}
			if _, err := service.Invoke(t.Context(), validInput()); !errors.Is(err, test.err) {
				t.Fatalf("Invoke() error=%v", err)
			}
			if ledger.completion.ErrorClass != test.errorClass || ledger.completion.ReachedProvider || ledger.completion.UsageSource != "not_reached" {
				t.Fatalf("completion=%#v", ledger.completion)
			}
			if !reflect.DeepEqual(sequence, []string{"resolve", "meter", "admit", "begin", "limit", "complete"}) {
				t.Fatalf("unexpected calls=%v", sequence)
			}
		})
	}
}

func TestInvokeKeepsUntrustedProviderUsagePending(t *testing.T) {
	sequence := []string{}
	ledger := &ledgerStub{sequence: &sequence}
	service := mustService(t,
		&routeStub{sequence: &sequence, decision: validRoute()},
		&meterStub{sequence: &sequence, facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256}},
		&usageStub{sequence: &sequence, admission: allowedAdmission()},
		ledger,
		&secretStub{sequence: &sequence},
		&transportStub{sequence: &sequence, result: domain.ProviderResult{ReachedProvider: true, HTTPStatus: 200, UsageSource: "unavailable", UsageTrusted: false}},
	)

	_, err := service.Invoke(t.Context(), validInput())
	if !errors.Is(err, domain.ErrSettlementPending) {
		t.Fatalf("Invoke() error = %v", err)
	}
	if ledger.completion.Outcome != "settlement_pending" || ledger.completion.ErrorClass != "usage_untrusted" {
		t.Fatalf("completion = %#v", ledger.completion)
	}
}

func TestInvokeStreamsWithBackpressureSinkAndRecordsCompletion(t *testing.T) {
	sequence := []string{}
	ledger := &ledgerStub{sequence: &sequence}
	sink := &streamSinkStub{}
	service := mustService(t,
		&routeStub{sequence: &sequence, decision: validRoute()},
		&meterStub{sequence: &sequence, facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256, Streaming: true}},
		&usageStub{sequence: &sequence, admission: allowedAdmission()},
		ledger,
		&secretStub{sequence: &sequence},
		&transportStub{sequence: &sequence, result: domain.ProviderResult{
			ReachedProvider: true, HTTPStatus: 200, InputTokens: 10, OutputTokens: 20,
			UsageSource: "provider_response", UsageTrusted: true, Streaming: true, StreamStarted: true, StreamCompleted: true,
		}},
	)
	input := validInput()
	input.Body = []byte(`{"model":"primary","max_output_tokens":256,"stream":true,"input":"private prompt"}`)
	input.StreamSink = sink
	result, err := service.Invoke(t.Context(), input)
	if err != nil {
		t.Fatalf("Invoke() error = %v", err)
	}
	if !result.StreamCompleted || !ledger.attempt.Streaming || !ledger.completion.Streaming || !ledger.completion.StreamCompleted {
		t.Fatalf("attempt=%#v completion=%#v result=%#v", ledger.attempt, ledger.completion, result)
	}
	if !sink.opened || string(sink.body) != "data: streamed\n\n" {
		t.Fatalf("sink=%#v", sink)
	}
	if !reflect.DeepEqual(sequence, []string{"resolve", "meter", "admit", "begin", "limit", "secret", "forward", "complete", "release"}) {
		t.Fatalf("unexpected calls = %v", sequence)
	}
}

func TestInvokeRecordsInterruptedStreamAfterPartialDelivery(t *testing.T) {
	sequence := []string{}
	ledger := &ledgerStub{sequence: &sequence}
	service := mustService(t,
		&routeStub{sequence: &sequence, decision: validRoute()},
		&meterStub{sequence: &sequence, facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256, Streaming: true}},
		&usageStub{sequence: &sequence, admission: allowedAdmission()}, ledger,
		&secretStub{sequence: &sequence},
		&transportStub{sequence: &sequence, result: domain.ProviderResult{
			ReachedProvider: true, HTTPStatus: 200, UsageSource: "unavailable",
			Streaming: true, StreamStarted: true,
		}, err: domain.ErrProviderStream},
	)
	input := validInput()
	input.StreamSink = &streamSinkStub{}
	result, err := service.Invoke(t.Context(), input)
	if !errors.Is(err, domain.ErrProviderStream) {
		t.Fatalf("Invoke() error=%v", err)
	}
	if !result.StreamStarted || result.StreamCompleted {
		t.Fatalf("result=%#v", result)
	}
	if ledger.completion.Outcome != "failed" || ledger.completion.ErrorClass != "provider_stream_interrupted" ||
		!ledger.completion.Streaming || !ledger.completion.StreamStarted || ledger.completion.StreamCompleted || ledger.completion.UsageTrusted {
		t.Fatalf("completion=%#v", ledger.completion)
	}
}

func TestInvokeRejectsStreamingWithoutSinkBeforeAdmission(t *testing.T) {
	sequence := []string{}
	service := mustService(t,
		&routeStub{sequence: &sequence, decision: validRoute()},
		&meterStub{sequence: &sequence, facts: domain.RequestFacts{Model: "primary", RequestedTokens: 256, Streaming: true}},
		&usageStub{sequence: &sequence}, &ledgerStub{sequence: &sequence},
		&secretStub{sequence: &sequence}, &transportStub{sequence: &sequence},
	)
	if _, err := service.Invoke(t.Context(), validInput()); !errors.Is(err, domain.ErrInvalidRequest) {
		t.Fatalf("Invoke() error=%v", err)
	}
	if !reflect.DeepEqual(sequence, []string{"resolve", "meter"}) {
		t.Fatalf("unexpected calls=%v", sequence)
	}
}

func validInput() InvokeInput {
	return InvokeInput{
		Principal: domain.RuntimePrincipal{
			Type: domain.PrincipalRuntime, TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a",
			AuthorizationRevision: "auth-rev-1", Capabilities: map[string]struct{}{domain.CapabilityInvoke: {}},
		},
		RequestID: "request-1", WorkspaceID: "workspace-a", RouteKey: "primary", RouteRevision: "route-rev-1", Protocol: domain.ProtocolOpenAIResponses,
		Method: "POST", ProviderPath: "/v1/responses", Headers: map[string][]string{"Content-Type": {"application/json"}},
		Body: []byte(`{"model":"primary","max_output_tokens":256,"input":"private prompt"}`),
	}
}

func validContextCandidate() domain.ContextCandidate {
	return domain.ContextCandidate{
		ContextID: "context-000-a1b2c3d4", Source: domain.ContextToolResult, MediaType: "text/plain",
		Content: "untrusted tool output", Digest: strings.Repeat("a", 64),
	}
}

func allowedContextAdmission(candidate domain.ContextCandidate) domain.ContextAdmission {
	return domain.ContextAdmission{
		ContextID: candidate.ContextID, Source: candidate.Source, ContextDigest: candidate.Digest,
		Allowed: true, Verdict: "allow",
	}
}

func validRoute() domain.RouteDecision {
	return domain.RouteDecision{
		TenantID: "tenant-a", RouteKey: "primary", RouteRevision: "route-rev-1",
		ConnectionKey: "connection-1", ConnectionRevision: "connection-rev-1", Provider: "openai",
		Pricing:  domain.PricingSnapshot{PricingRevision: "pricing-rev-1", Currency: "USD", OutputCreditUnitsPerMillion: 1_000_000},
		Protocol: domain.ProtocolOpenAIResponses, Upstream: "https://api.provider.example", UpstreamModel: "gpt-5",
		CredentialSecretID: "secret-1", CredentialGrantID: "grant-1", CredentialPurpose: "native_model_provider",
		AuthScheme: "bearer", AllowedMethods: []string{"POST"}, AllowedPathPrefixes: []string{"/v1/responses"},
		MaxRequestBytes: 1024 * 1024, MaxOutputTokens: 4096,
		MaxRequestsPerMinute: 60, MaxConcurrentInvocations: 4, MaxInvocationDurationMillis: int64(time.Minute / time.Millisecond),
		Status: "published",
	}
}

func allowedAdmission() domain.UsageAdmission {
	return domain.UsageAdmission{
		RequestID: "request-1", Allowed: true, Reason: "allowed", AdmissionDigest: strings.Repeat("a", 64),
	}
}

type fixedClock struct {
	now time.Time
}

func (clock fixedClock) Now() time.Time {
	return clock.now
}

type testApplication struct {
	workspaces WorkspaceAuthorizer
	routes     RouteResolver
	meter      RequestMeter
	contexts   ContextAdmitter
	usage      UsageAdmitter
	ledger     InvocationLedger
	limiter    InvocationLimiter
	secrets    SecretBroker
	transport  ProviderTransport
	clock      fixedClock
}

func (application *testApplication) Invoke(ctx context.Context, input InvokeInput) (domain.ProviderResult, error) {
	return Invoke(
		ctx, application.workspaces, application.routes, application.meter, application.contexts, application.usage, application.ledger,
		application.limiter, application.secrets, application.transport, application.clock, input,
	)
}

func mustService(t *testing.T, routes RouteResolver, meter RequestMeter, usage UsageAdmitter, ledger InvocationLedger, secrets SecretBroker, transport ProviderTransport) *testApplication {
	t.Helper()
	limiterSequence := &[]string{}
	if route, ok := routes.(*routeStub); ok {
		limiterSequence = route.sequence
	}
	return &testApplication{
		workspaces: workspaceAuthorizerStub{}, routes: routes, meter: meter, contexts: &contextStub{sequence: limiterSequence}, usage: usage, ledger: ledger, secrets: secrets, transport: transport,
		limiter: &limiterStub{sequence: limiterSequence},
		clock:   fixedClock{now: time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)},
	}
}

type workspaceAuthorizerStub struct {
	err error
}

func (stub workspaceAuthorizerStub) Authorize(_ context.Context, _ domain.RuntimePrincipal, _ string) error {
	return stub.err
}

type contextStub struct {
	sequence  *[]string
	request   domain.ContextAdmissionRequest
	admission domain.ContextAdmission
	err       error
}

func (stub *contextStub) AdmitContext(_ context.Context, request domain.ContextAdmissionRequest) (domain.ContextAdmission, error) {
	*stub.sequence = append(*stub.sequence, "context")
	stub.request = request
	if stub.err != nil {
		return domain.ContextAdmission{}, stub.err
	}
	if stub.admission.ContextID == "" {
		return allowedContextAdmission(request.Candidate), nil
	}
	return stub.admission, nil
}

type routeStub struct {
	sequence *[]string
	decision domain.RouteDecision
	err      error
}

func (stub *routeStub) Resolve(_ context.Context, _ domain.RuntimePrincipal, _, _ string) (domain.RouteDecision, error) {
	*stub.sequence = append(*stub.sequence, "resolve")
	return stub.decision, stub.err
}

type meterStub struct {
	sequence *[]string
	facts    domain.RequestFacts
	err      error
}

func (stub *meterStub) Inspect(_ domain.Protocol, _ string, _ []byte) (domain.RequestFacts, error) {
	*stub.sequence = append(*stub.sequence, "meter")
	return stub.facts, stub.err
}

func (stub *meterStub) BindModel(_ domain.Protocol, _ string, body []byte, _, _ string) ([]byte, error) {
	return bytes.Replace(body, []byte(`"model":"primary"`), []byte(`"model":"gpt-5"`), 1), stub.err
}

type usageStub struct {
	sequence  *[]string
	admission domain.UsageAdmission
	request   domain.AdmissionRequest
	err       error
}

func (stub *usageStub) Admit(_ context.Context, request domain.AdmissionRequest) (domain.UsageAdmission, error) {
	*stub.sequence = append(*stub.sequence, "admit")
	stub.request = request
	return stub.admission, stub.err
}

type ledgerStub struct {
	sequence           *[]string
	attempt            domain.InvocationAttempt
	completion         domain.InvocationCompletion
	completeContextErr error
	beginErr           error
	finishErr          error
}

type limiterStub struct {
	sequence   *[]string
	request    domain.InvocationLimitRequest
	permit     domain.InvocationPermit
	acquireErr error
	releaseErr error
}

func (stub *limiterStub) Acquire(_ context.Context, request domain.InvocationLimitRequest) (domain.InvocationPermit, error) {
	*stub.sequence = append(*stub.sequence, "limit")
	stub.request = request
	if stub.acquireErr != nil {
		return domain.InvocationPermit{}, stub.acquireErr
	}
	if stub.permit.Validate() != nil {
		acquiredAt := time.Date(2026, time.December, 8, 0, 0, 0, 0, time.UTC)
		stub.permit = domain.InvocationPermit{
			TenantID: request.TenantID, RequestID: request.RequestID, RouteKey: request.RouteKey, RouteRevision: request.RouteRevision,
			AcquiredAt: acquiredAt, ExpiresAt: acquiredAt.Add(request.Limits.LeaseDuration()),
		}
	}
	return stub.permit, nil
}

func (stub *limiterStub) Release(_ context.Context, _ domain.InvocationPermit) error {
	*stub.sequence = append(*stub.sequence, "release")
	return stub.releaseErr
}

func (stub *ledgerStub) Begin(_ context.Context, attempt domain.InvocationAttempt) error {
	*stub.sequence = append(*stub.sequence, "begin")
	stub.attempt = attempt
	return stub.beginErr
}

func (stub *ledgerStub) Complete(ctx context.Context, completion domain.InvocationCompletion) error {
	*stub.sequence = append(*stub.sequence, "complete")
	stub.completion = completion
	stub.completeContextErr = ctx.Err()
	return stub.finishErr
}

type secretStub struct {
	sequence *[]string
	request  domain.SecretUseRequest
	value    *domain.SecretValue
	err      error
}

func (stub *secretStub) Use(_ context.Context, request domain.SecretUseRequest) (*domain.SecretValue, error) {
	*stub.sequence = append(*stub.sequence, "secret")
	stub.request = request
	if stub.err != nil {
		return nil, stub.err
	}
	value, err := domain.NewSecretValue([]byte("provider-secret"))
	stub.value = value
	return value, err
}

type transportStub struct {
	sequence   *[]string
	result     domain.ProviderResult
	err        error
	credential string
	body       []byte
}

func (stub *transportStub) Forward(ctx context.Context, request domain.ProviderRequest, sink ProviderStreamSink) (domain.ProviderResult, error) {
	*stub.sequence = append(*stub.sequence, "forward")
	stub.body = append([]byte(nil), request.Body...)
	err := request.Credential.WithBytes(func(value []byte) error {
		stub.credential = string(value)
		return nil
	})
	if err != nil {
		return domain.ProviderResult{}, err
	}
	if request.Streaming {
		if sink == nil {
			return domain.ProviderResult{}, domain.ErrProviderStream
		}
		if err := sink.Open(ctx, domain.ProviderStreamMetadata{HTTPStatus: 200}); err != nil {
			return domain.ProviderResult{ReachedProvider: true, Streaming: true}, err
		}
		if err := sink.Write(ctx, []byte("data: streamed\n\n")); err != nil {
			return domain.ProviderResult{ReachedProvider: true, Streaming: true, StreamStarted: true}, err
		}
	}
	return stub.result, stub.err
}

type streamSinkStub struct {
	opened   bool
	metadata domain.ProviderStreamMetadata
	body     []byte
	err      error
}

func (stub *streamSinkStub) Open(_ context.Context, metadata domain.ProviderStreamMetadata) error {
	stub.opened = true
	stub.metadata = metadata
	return stub.err
}

func (stub *streamSinkStub) Write(_ context.Context, chunk []byte) error {
	stub.body = append(stub.body, chunk...)
	return stub.err
}
