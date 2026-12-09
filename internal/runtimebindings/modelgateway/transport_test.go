package modelgateway

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	"github.com/domainry/praxis-llm-gateway/internal/security/netpolicy"
)

func TestTransportForwardsOnlyGatewayOwnedHeadersAndInspectsUsage(t *testing.T) {
	fixtures := []struct {
		name          string
		protocol      domain.Protocol
		path          string
		authScheme    string
		authName      string
		response      string
		wantAuthName  string
		wantAuthValue string
		wantUsage     []int64
	}{
		{
			name: "openai responses", protocol: domain.ProtocolOpenAIResponses, path: "/v1/responses", authScheme: "bearer",
			response:     `{"id":"response-1","usage":{"input_tokens":11,"output_tokens":7,"input_tokens_details":{"cached_tokens":3}}}`,
			wantAuthName: "Authorization", wantAuthValue: "Bearer provider-secret-token", wantUsage: []int64{11, 7, 3, 0},
		},
		{
			name: "openai chat", protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions", authScheme: "bearer",
			response:     `{"id":"chat-1","usage":{"prompt_tokens":13,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":2}}}`,
			wantAuthName: "Authorization", wantAuthValue: "Bearer provider-secret-token", wantUsage: []int64{13, 5, 2, 0},
		},
		{
			name: "anthropic", protocol: domain.ProtocolAnthropic, path: "/v1/messages", authScheme: "x_api_key",
			response:     `{"id":"message-1","usage":{"input_tokens":17,"output_tokens":9,"cache_read_input_tokens":4,"cache_creation_input_tokens":6}}`,
			wantAuthName: "X-API-Key", wantAuthValue: "provider-secret-token", wantUsage: []int64{17, 9, 4, 6},
		},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			var observed *http.Request
			client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
				observed = request.Clone(request.Context())
				observed.Header = request.Header.Clone()
				return &http.Response{
					StatusCode: http.StatusOK,
					Header: http.Header{
						"Content-Type": []string{"application/json"},
						"X-Request-Id": []string{"provider-request-1"},
						"Set-Cookie":   []string{"provider_session=secret"},
					},
					Body: io.NopCloser(strings.NewReader(fixture.response)),
				}, nil
			})}
			transport := &Transport{client: client, maximumBodyBytes: maximumProviderResponseBytes}
			credential, err := domain.NewSecretValue([]byte("provider-secret-token"))
			if err != nil {
				t.Fatal(err)
			}
			defer credential.Destroy()
			result, err := transport.Forward(t.Context(), domain.ProviderRequest{
				RequestID: "request-1", Protocol: fixture.protocol, Method: http.MethodPost, ProviderPath: fixture.path,
				Headers: map[string][]string{"Content-Type": {"application/json"}, "X-Untrusted": {"do-not-forward"}},
				Body:    []byte(`{"private":"prompt"}`), Upstream: "https://api.openai.com",
				AuthScheme: fixture.authScheme, AuthHeaderName: fixture.authName, Credential: credential,
			}, nil)
			if err != nil {
				t.Fatalf("Forward() error = %v", err)
			}
			if observed == nil || observed.URL.String() != "https://api.openai.com:443"+fixture.path {
				t.Fatalf("observed URL = %v", observed)
			}
			if observed.Header.Get(fixture.wantAuthName) != fixture.wantAuthValue || observed.Header.Get("X-Untrusted") != "" {
				t.Fatalf("observed headers = %#v", observed.Header)
			}
			if fixture.protocol == domain.ProtocolAnthropic && observed.Header.Get("Anthropic-Version") != "2023-06-01" {
				t.Fatalf("Anthropic-Version = %q", observed.Header.Get("Anthropic-Version"))
			}
			if observed.Header.Get("Content-Type") != "application/json" || observed.Header.Get("Accept") != "application/json" {
				t.Fatalf("content headers = %#v", observed.Header)
			}
			if !result.ReachedProvider || result.UsageSource != "provider_response" || result.ProviderReference != "provider-request-1" || result.Headers["Set-Cookie"] != nil || string(result.Body) != fixture.response || !result.UsageTrusted {
				t.Fatalf("result = %#v", result)
			}
			usage := []int64{result.InputTokens, result.OutputTokens, result.CacheReadTokens, result.CacheCreationTokens}
			if !reflect.DeepEqual(usage, fixture.wantUsage) {
				t.Fatalf("usage = %v, want %v", usage, fixture.wantUsage)
			}
			if observed.Header.Get(fixture.wantAuthName) == "" {
				t.Fatal("provider authorization was not injected")
			}
		})
	}
}

func TestTransportDoesNotReturnProviderErrorBody(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"error":"provider leaked sk-secret"}`)),
		}, nil
	})}
	transport := &Transport{client: client, maximumBodyBytes: maximumProviderResponseBytes}
	credential, _ := domain.NewSecretValue([]byte("provider-secret-token"))
	defer credential.Destroy()
	result, err := transport.Forward(t.Context(), providerRequest(credential), nil)
	if !errors.Is(err, domain.ErrProviderRejected) {
		t.Fatalf("Forward() error = %v", err)
	}
	if !result.ReachedProvider || result.UsageSource != "unavailable" || result.HTTPStatus != http.StatusUnauthorized || len(result.Body) != 0 || strings.Contains(err.Error(), "sk-secret") {
		t.Fatalf("provider error leaked: result=%#v error=%v", result, err)
	}
}

func TestTransportRejectsProviderCredentialEchoFromBodyAndReference(t *testing.T) {
	credentialText := "provider-secret-token"
	for name, response := range map[string]*http.Response{
		"body": {
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(strings.NewReader(
				`{"output":"provider-secret-token","usage":{"input_tokens":1,"output_tokens":1}}`,
			)),
		},
		"reference": {
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type": []string{"application/json"},
				"X-Request-Id": []string{credentialText},
			},
			Body: io.NopCloser(strings.NewReader(
				`{"id":"response-1","usage":{"input_tokens":1,"output_tokens":1}}`,
			)),
		},
	} {
		t.Run(name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return response, nil
			})}
			transport := &Transport{client: client, maximumBodyBytes: maximumProviderResponseBytes}
			credential, _ := domain.NewSecretValue([]byte(credentialText))
			defer credential.Destroy()
			result, err := transport.Forward(t.Context(), providerRequest(credential), nil)
			if !errors.Is(err, domain.ErrProviderResponse) || len(result.Body) != 0 || result.ProviderReference != "" || strings.Contains(err.Error(), credentialText) {
				t.Fatalf("result=%#v error=%v", result, err)
			}
		})
	}
}

func TestTransportRequiresJSONContentTypeForSuccessfulResponse(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       io.NopCloser(strings.NewReader(`{"usage":{"input_tokens":1,"output_tokens":1}}`)),
		}, nil
	})}
	transport := &Transport{client: client, maximumBodyBytes: maximumProviderResponseBytes}
	credential, _ := domain.NewSecretValue([]byte("provider-secret-token"))
	defer credential.Destroy()
	result, err := transport.Forward(t.Context(), providerRequest(credential), nil)
	if !errors.Is(err, domain.ErrProviderResponse) || len(result.Body) != 0 {
		t.Fatalf("result=%#v error=%v", result, err)
	}
}

func TestTransportTreatsMissingOrAmbiguousUsageAsUntrusted(t *testing.T) {
	for _, body := range []string{
		`{"id":"response-1"}`,
		`{"usage":{"input_tokens":1,"input_tokens":2,"output_tokens":3}}`,
		`{"usage":{"input_tokens":1.5,"output_tokens":3}}`,
	} {
		t.Run(body, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			transport := &Transport{client: client, maximumBodyBytes: maximumProviderResponseBytes}
			credential, _ := domain.NewSecretValue([]byte("provider-secret-token"))
			defer credential.Destroy()
			result, err := transport.Forward(t.Context(), providerRequest(credential), nil)
			if err != nil {
				t.Fatalf("Forward() error = %v", err)
			}
			if !result.ReachedProvider || result.UsageTrusted || result.UsageSource != "unavailable" {
				t.Fatalf("result=%#v for %s", result, body)
			}
		})
	}
}

func TestTransportRejectsUnsafeCredentialAndOversizedResponse(t *testing.T) {
	called := false
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		called = true
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("12345"))}, nil
	})}
	transport := &Transport{client: client, maximumBodyBytes: 4}
	unsafeCredential, _ := domain.NewSecretValue([]byte("secret\r\ninjected"))
	_, err := transport.Forward(t.Context(), providerRequest(unsafeCredential), nil)
	unsafeCredential.Destroy()
	if !errors.Is(err, domain.ErrCredentialUnavailable) || called {
		t.Fatalf("unsafe credential: error=%v called=%t", err, called)
	}

	safeCredential, _ := domain.NewSecretValue([]byte("provider-secret-token"))
	defer safeCredential.Destroy()
	_, err = transport.Forward(t.Context(), providerRequest(safeCredential), nil)
	if !errors.Is(err, domain.ErrProviderResponse) {
		t.Fatalf("oversized response error = %v", err)
	}
}

func TestGuardedDialerPinsValidatedPublicAddressAndRejectsMixedAnswers(t *testing.T) {
	dialReached := errors.New("dial reached")
	underlying := &dialerStub{err: dialReached}
	guard := &guardedDialer{
		resolver: &resolverStub{addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")}},
		dialer:   underlying,
	}
	_, err := guard.DialContext(t.Context(), "tcp", "provider.example:443")
	if !errors.Is(err, dialReached) || underlying.address != "8.8.8.8:443" {
		t.Fatalf("public dial: address=%q error=%v", underlying.address, err)
	}

	underlying.address = ""
	guard.resolver = &resolverStub{addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("169.254.169.254")}}
	_, err = guard.DialContext(t.Context(), "tcp", "provider.example:443")
	if !errors.Is(err, netpolicy.ErrForbiddenDestination) || underlying.address != "" {
		t.Fatalf("mixed DNS answer: address=%q error=%v", underlying.address, err)
	}
}

func TestNewTransportDisablesProxyRedirectsAndLegacyTLS(t *testing.T) {
	transport := NewTransport()
	defer transport.CloseIdleConnections()
	roundTripper, ok := transport.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T", transport.client.Transport)
	}
	if roundTripper.Proxy != nil || roundTripper.TLSClientConfig.MinVersion != tls.VersionTLS12 || !roundTripper.DisableCompression || roundTripper.MaxResponseHeaderBytes != 64*1024 {
		t.Fatalf("unsafe transport settings = %#v", roundTripper)
	}
	request, _ := http.NewRequest(http.MethodGet, "https://other.example", nil)
	if !errors.Is(transport.client.CheckRedirect(request, nil), http.ErrUseLastResponse) {
		t.Fatal("redirect policy does not reject redirect following")
	}
}

func providerRequest(credential *domain.SecretValue) domain.ProviderRequest {
	return domain.ProviderRequest{
		RequestID: "request-1", Protocol: domain.ProtocolOpenAIResponses, Method: http.MethodPost,
		ProviderPath: "/v1/responses", Headers: map[string][]string{"Content-Type": {"application/json"}},
		Body: []byte(`{"model":"gpt-5"}`), Upstream: "https://api.openai.com", AuthScheme: "bearer", Credential: credential,
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

type resolverStub struct {
	addresses []netip.Addr
	err       error
}

func (stub *resolverStub) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return stub.addresses, stub.err
}

type dialerStub struct {
	address string
	err     error
}

func (stub *dialerStub) DialContext(_ context.Context, _ string, address string) (net.Conn, error) {
	stub.address = address
	return nil, stub.err
}
