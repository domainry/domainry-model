package modelgateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

var usageClientTestNow = time.Date(2026, time.December, 9, 2, 3, 4, 0, time.UTC)

func TestUsageClientAdmitUsesTenantBoundTokenWithoutSendingTenantOrSensitiveModelData(t *testing.T) {
	tokens := &secretTokenSourceStub{token: validUsageServiceToken(usageServiceAdmitAction)}
	client := testUsageClient(tokens, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path != usageServiceAdmissionPath || request.Header.Get("Authorization") != "Bearer service-token-value" ||
			request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Accept") != "application/json" {
			t.Fatalf("request=%s headers=%v", request.URL.String(), request.Header)
		}
		content, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if json.Unmarshal(content, &payload) != nil || payload["request_id"] != "request-a" ||
			payload["user_id"] != "user-a" || payload["runtime_id"] != "runtime-a" {
			t.Fatalf("payload=%s", content)
		}
		for _, forbidden := range []string{"tenant_id", "prompt", "body", "secret", "provider_api_key", "authorization_revision"} {
			if _, exists := payload[forbidden]; exists {
				t.Fatalf("payload contains forbidden field %q: %s", forbidden, content)
			}
		}
		return usageResponse(http.StatusOK, "application/json", "", `{"request_id":"request-a","allowed":true,"reason":"allowed","admission_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","replayed":false,"created_at":"2026-12-09T02:03:04Z"}`), nil
	}))
	admission, err := client.Admit(t.Context(), validUsageAdmissionRequest())
	if err != nil || admission.RequestID != "request-a" || !admission.Allowed ||
		admission.AdmissionDigest != strings.Repeat("a", 64) {
		t.Fatalf("admission=%#v error=%v", admission, err)
	}
	expectedTokenRequest := ServiceTokenRequest{
		TenantID: "tenant-a", Audience: usageServiceAudience,
		Grants: []ServiceGrant{{Resource: usageServiceResource, Action: usageServiceAdmitAction}},
	}
	if tokens.calls != 1 || !reflect.DeepEqual(tokens.request, expectedTokenRequest) {
		t.Fatalf("token request=%#v calls=%d", tokens.request, tokens.calls)
	}
}

func TestUsageClientSettlementSendsOnlyTrustedEvidenceAndAcceptsReceipt(t *testing.T) {
	tokens := &secretTokenSourceStub{token: validUsageServiceToken(usageServiceSettleAction)}
	client := testUsageClient(tokens, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path != usageServiceSettlementPath {
			t.Fatalf("path=%q", request.URL.Path)
		}
		content, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if json.Unmarshal(content, &payload) != nil || payload["request_id"] != "request-a" || payload["provider_model"] != "gpt-5" {
			t.Fatalf("payload=%s", content)
		}
		for _, forbidden := range []string{"tenant_id", "user_id", "runtime_id", "prompt", "body", "secret", "admission_digest"} {
			if _, exists := payload[forbidden]; exists {
				t.Fatalf("payload contains forbidden field %q: %s", forbidden, content)
			}
		}
		return usageResponse(http.StatusOK, "application/json", "", `{"request_id":"request-a","invocation_id":"invocation-a","replayed":false,"recorded_at":"2026-12-09T02:03:04Z"}`), nil
	}))
	if err := client.Settle(t.Context(), validUsageSettlementEvidence()); err != nil {
		t.Fatal(err)
	}
	expectedTokenRequest := ServiceTokenRequest{
		TenantID: "tenant-a", Audience: usageServiceAudience,
		Grants: []ServiceGrant{{Resource: usageServiceResource, Action: usageServiceSettleAction}},
	}
	if !reflect.DeepEqual(tokens.request, expectedTokenRequest) {
		t.Fatalf("token request=%#v", tokens.request)
	}
}

func TestUsageClientRejectsTokenScopeMismatchBeforeNetwork(t *testing.T) {
	mutations := map[string]func(*ServiceToken){
		"tenant":      func(token *ServiceToken) { token.TenantID = "tenant-b" },
		"application": func(token *ServiceToken) { token.ApplicationKey = "praxis-code-runtime" },
		"audience":    func(token *ServiceToken) { token.Audience = "praxis-secret" },
		"grant": func(token *ServiceToken) {
			token.Grants = []ServiceGrant{{Resource: usageServiceResource, Action: usageServiceSettleAction}}
		},
		"expired":    func(token *ServiceToken) { token.ExpiresAt = usageClientTestNow },
		"long lived": func(token *ServiceToken) { token.ExpiresAt = usageClientTestNow.Add(6 * time.Minute) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			token := validUsageServiceToken(usageServiceAdmitAction)
			mutate(&token)
			networkCalls := 0
			client := testUsageClient(&secretTokenSourceStub{token: token}, roundTripFunc(func(*http.Request) (*http.Response, error) {
				networkCalls++
				return nil, errors.New("network must not be called")
			}))
			_, err := client.Admit(t.Context(), validUsageAdmissionRequest())
			assertUsageError(t, err, "usage_unauthorized", false)
			if networkCalls != 0 || strings.Contains(err.Error(), "service-token-value") {
				t.Fatalf("network_calls=%d error=%v", networkCalls, err)
			}
		})
	}
}

func TestUsageClientRejectsAmbiguousOrSensitiveResponsesWithoutReflection(t *testing.T) {
	fixtures := map[string]*http.Response{
		"wrong type":    usageResponse(http.StatusOK, "text/plain", "", "llm-token-value"),
		"encoding":      usageResponse(http.StatusOK, "application/json", "gzip", `{}`),
		"redirect":      usageResponse(http.StatusTemporaryRedirect, "text/html", "", "llm-token-value"),
		"unknown":       usageResponse(http.StatusOK, "application/json", "", `{"request_id":"request-a","allowed":true,"reason":"allowed","admission_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","replayed":false,"created_at":"2026-12-09T02:03:04Z","secret":"llm-token-value"}`),
		"duplicate":     usageResponse(http.StatusOK, "application/json", "", `{"request_id":"request-a","request_id":"request-b","allowed":true,"reason":"allowed","admission_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","replayed":false,"created_at":"2026-12-09T02:03:04Z"}`),
		"wrong request": usageResponse(http.StatusOK, "application/json", "", `{"request_id":"request-b","allowed":true,"reason":"allowed","admission_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","replayed":false,"created_at":"2026-12-09T02:03:04Z"}`),
		"bad digest":    usageResponse(http.StatusOK, "application/json", "", `{"request_id":"request-a","allowed":true,"reason":"allowed","admission_digest":"llm-token-value","replayed":false,"created_at":"2026-12-09T02:03:04Z"}`),
	}
	for name, response := range fixtures {
		t.Run(name, func(t *testing.T) {
			client := testUsageClient(&secretTokenSourceStub{token: validUsageServiceToken(usageServiceAdmitAction)}, roundTripFunc(func(*http.Request) (*http.Response, error) {
				return response, nil
			}))
			_, err := client.Admit(t.Context(), validUsageAdmissionRequest())
			assertUsageError(t, err, "usage_response_invalid", false)
			if strings.Contains(err.Error(), "llm-token-value") {
				t.Fatalf("error reflected response: %v", err)
			}
		})
	}
}

func TestUsageClientClassifiesSettlementFailuresWithoutRawBody(t *testing.T) {
	tests := map[string]struct {
		status    int
		class     string
		retryable bool
	}{
		"invalid":      {status: http.StatusBadRequest, class: "usage_invalid"},
		"unauthorized": {status: http.StatusUnauthorized, class: "usage_unauthorized"},
		"not found":    {status: http.StatusNotFound, class: "usage_not_found"},
		"conflict":     {status: http.StatusConflict, class: "usage_conflict"},
		"rate limited": {status: http.StatusTooManyRequests, class: "usage_rate_limited", retryable: true},
		"unavailable":  {status: http.StatusServiceUnavailable, class: "usage_unavailable", retryable: true},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			client := testUsageClient(&secretTokenSourceStub{token: validUsageServiceToken(usageServiceSettleAction)}, roundTripFunc(func(*http.Request) (*http.Response, error) {
				return usageResponse(test.status, "application/json", "", `{"code":"llm-token-value"}`), nil
			}))
			err := client.Settle(t.Context(), validUsageSettlementEvidence())
			assertUsageError(t, err, test.class, test.retryable)
			if strings.Contains(err.Error(), "llm-token-value") {
				t.Fatalf("error reflected body: %v", err)
			}
		})
	}
}

func TestNewUsageClientPinsEndpointAndRejectsUnsafeConfiguration(t *testing.T) {
	resolver := &countingSecretResolver{addresses: []netip.Addr{netip.MustParseAddr("10.0.0.9")}}
	client, err := newUsageClient(
		t.Context(), UsageClientConfig{Endpoint: "https://usage.internal:31941"},
		&secretTokenSourceStub{}, resolver, &dialerStub{},
	)
	if err != nil || resolver.calls != 1 {
		t.Fatalf("client=%#v resolver_calls=%d error=%v", client, resolver.calls, err)
	}
	transport, ok := client.client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || !transport.DisableCompression || transport.DialContext == nil ||
		transport.TLSClientConfig == nil || client.client.CheckRedirect == nil {
		t.Fatalf("transport=%#v", client.client.Transport)
	}
	client.CloseIdleConnections()

	tests := map[string]struct {
		config    UsageClientConfig
		addresses []netip.Addr
	}{
		"production http":     {config: UsageClientConfig{Endpoint: "http://usage.internal:31941"}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.9")}},
		"path":                {config: UsageClientConfig{Endpoint: "https://usage.internal:31941/base"}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.9")}},
		"userinfo":            {config: UsageClientConfig{Endpoint: "https://user:secret@usage.internal:31941"}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.9")}},
		"loopback production": {config: UsageClientConfig{Endpoint: "https://usage.internal:31941"}, addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		"metadata":            {config: UsageClientConfig{Endpoint: "https://usage.internal:31941"}, addresses: []netip.Addr{netip.MustParseAddr("169.254.169.254")}},
		"mixed": {config: UsageClientConfig{Endpoint: "https://usage.internal:31941"}, addresses: []netip.Addr{
			netip.MustParseAddr("10.0.0.9"), netip.MustParseAddr("169.254.169.254"),
		}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := newUsageClient(
				t.Context(), test.config, &secretTokenSourceStub{},
				&countingSecretResolver{addresses: test.addresses}, &dialerStub{},
			)
			if !errors.Is(err, ErrUsageClientConfiguration) || strings.Contains(err.Error(), test.config.Endpoint) {
				t.Fatalf("error=%v", err)
			}
		})
	}
	development, err := newUsageClient(
		t.Context(), UsageClientConfig{Endpoint: "http://localhost:31941", Development: true},
		&secretTokenSourceStub{}, &countingSecretResolver{addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, &dialerStub{},
	)
	if err != nil {
		t.Fatalf("development loopback: %v", err)
	}
	development.CloseIdleConnections()
	dockerDevelopment, err := newUsageClient(
		t.Context(), UsageClientConfig{Endpoint: "http://usage:31941", Development: true, DevelopmentHost: "usage"},
		&secretTokenSourceStub{}, &countingSecretResolver{addresses: []netip.Addr{netip.MustParseAddr("10.0.0.9")}}, &dialerStub{},
	)
	if err != nil {
		t.Fatalf("explicit local Docker service: %v", err)
	}
	dockerDevelopment.CloseIdleConnections()
}

func testUsageClient(tokens ServiceTokenSource, roundTripper http.RoundTripper) *UsageClient {
	endpoint, _ := url.Parse("https://usage.internal:31941")
	return &UsageClient{
		endpoint: endpoint, tokens: tokens, client: &http.Client{Transport: roundTripper},
		now: func() time.Time { return usageClientTestNow },
	}
}

func validUsageServiceToken(action string) ServiceToken {
	return ServiceToken{
		AccessToken: "service-token-value", TenantID: "tenant-a", ApplicationKey: gatewayServiceApplication,
		Audience: usageServiceAudience, Grants: []ServiceGrant{{Resource: usageServiceResource, Action: action}},
		ExpiresAt: usageClientTestNow.Add(time.Minute),
	}
}

func validUsageAdmissionRequest() domain.AdmissionRequest {
	return domain.AdmissionRequest{
		RequestID: "request-a", TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a",
		RouteKey: "route-a", RouteRevision: "route-revision-a",
		ConnectionKey: "connection-a", ConnectionRevision: "connection-revision-a",
		Protocol: domain.ProtocolOpenAIResponses, Provider: "openai", ProviderModel: "gpt-5",
		RequestedOutputTokens: 100,
		Pricing: domain.PricingSnapshot{
			PricingRevision: "pricing-revision-a", Currency: "USD",
			InputProviderMicrosPerMillion: 1_000_000, OutputProviderMicrosPerMillion: 2_000_000,
			InputCreditUnitsPerMillion: 1_000_000, OutputCreditUnitsPerMillion: 2_000_000,
		},
	}
}

func validUsageSettlementEvidence() domain.SettlementEvidence {
	return domain.SettlementEvidence{
		TenantID: "tenant-a", RequestID: "request-a", RouteKey: "route-a", RouteRevision: "route-revision-a",
		ConnectionKey: "connection-a", ConnectionRevision: "connection-revision-a", PricingRevision: "pricing-revision-a",
		Protocol: domain.ProtocolOpenAIResponses, Provider: "openai", ProviderModel: "gpt-5", Outcome: "success",
		ReachedProvider: true, UsageSource: "provider_response", UsageTrusted: true,
		InputTokens: 10, OutputTokens: 20, HTTPStatus: 200, ProviderReference: "provider-request-a",
		FirstTokenMillis: 50, DurationMillis: 100, OccurredAt: usageClientTestNow,
	}
}

func usageResponse(status int, contentType, encoding, body string) *http.Response {
	header := make(http.Header)
	if contentType != "" {
		header.Set("Content-Type", contentType)
	}
	if encoding != "" {
		header.Set("Content-Encoding", encoding)
	}
	return &http.Response{
		StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)),
	}
}

func assertUsageError(t *testing.T, err error, class string, retryable bool) {
	t.Helper()
	if err == nil {
		t.Fatal("expected usage error")
	}
	var classified interface {
		SettlementErrorClass() string
		Retryable() bool
	}
	if !errors.As(err, &classified) || classified.SettlementErrorClass() != class || classified.Retryable() != retryable {
		t.Fatalf("error=%#v class=%q retryable=%t", err, class, retryable)
	}
}
