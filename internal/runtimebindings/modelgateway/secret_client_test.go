package modelgateway

import (
	"bytes"
	"context"
	"crypto/tls"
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

var secretClientTestNow = time.Date(2026, 12, 8, 8, 0, 0, 0, time.UTC)

func TestSecretClientUsesExactTenantTokenAndCompositeRouteScope(t *testing.T) {
	tokens := &secretTokenSourceStub{token: validSecretServiceToken()}
	var observed *http.Request
	client := testSecretClient(tokens, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		observed = request.Clone(request.Context())
		observed.Header = request.Header.Clone()
		content, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		observed.Body = io.NopCloser(bytes.NewReader(content))
		return secretResponse(http.StatusOK, "application/octet-stream", "", "provider-secret-token"), nil
	}))
	secret, err := client.Use(t.Context(), validSecretUseRequest())
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	if err := secret.WithBytes(func(value []byte) error {
		if string(value) != "provider-secret-token" {
			t.Fatalf("secret value = %q", value)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if tokens.calls != 1 || tokens.request.TenantID != "tenant-a" || tokens.request.Audience != secretServiceAudience ||
		!reflect.DeepEqual(tokens.request.Grants, []ServiceGrant{{Resource: secretServiceResource, Action: secretServiceAction}}) {
		t.Fatalf("token request = %+v calls=%d", tokens.request, tokens.calls)
	}
	if observed == nil || observed.Method != http.MethodPost || observed.URL.Scheme != "https" || observed.URL.Host != "secret.internal:31942" ||
		observed.URL.Path != secretServiceUsePath || observed.URL.RawQuery != "" || observed.Header.Get("Authorization") != "Bearer service-token-value" ||
		observed.Header.Get("Content-Type") != "application/json" || observed.Header.Get("Accept") != "application/octet-stream" ||
		observed.Header.Get("Cookie") != "" || observed.Header.Get("Forwarded") != "" {
		t.Fatalf("request = %#v", observed)
	}
	var payload map[string]any
	if err := json.NewDecoder(observed.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"user_id": "user-a", "runtime_id": "runtime-a", "workspace_id": "workspace-a",
		"grant_id": "grant-a", "secret_id": "secret-a", "route_key": "route-a", "route_revision": "route-revision-a",
		"connection_key": "connection-a", "connection_revision": "connection-revision-a", "purpose": "native_model_provider",
	}
	if !reflect.DeepEqual(payload, want) {
		t.Fatalf("payload = %#v", payload)
	}
	for _, forbidden := range []string{"tenant_id", "authorization_revision"} {
		if _, exists := payload[forbidden]; exists {
			t.Fatalf("payload contains %s", forbidden)
		}
	}
}

func TestSecretClientRejectsTokenScopeMismatchBeforeNetwork(t *testing.T) {
	tests := map[string]func(*ServiceToken){
		"tenant":      func(token *ServiceToken) { token.TenantID = "tenant-b" },
		"application": func(token *ServiceToken) { token.ApplicationKey = "praxis-node" },
		"audience":    func(token *ServiceToken) { token.Audience = "praxis-node" },
		"grant":       func(token *ServiceToken) { token.Grants[0].Action = "manage" },
		"extra grant": func(token *ServiceToken) {
			token.Grants = append(token.Grants, ServiceGrant{Resource: "secret", Action: "manage"})
		},
		"expired": func(token *ServiceToken) { token.ExpiresAt = secretClientTestNow },
		"excessive ttl": func(token *ServiceToken) {
			token.ExpiresAt = secretClientTestNow.Add(maximumServiceTokenTimeToLive + time.Second)
		},
		"header injection": func(token *ServiceToken) { token.AccessToken = "service-token-value\r\nX-Evil: true" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			token := validSecretServiceToken()
			mutate(&token)
			called := false
			client := testSecretClient(&secretTokenSourceStub{token: token}, roundTripFunc(func(*http.Request) (*http.Response, error) {
				called = true
				return nil, errors.New("network reached")
			}))
			_, err := client.Use(t.Context(), validSecretUseRequest())
			if !errors.Is(err, domain.ErrCredentialUnavailable) || called || strings.Contains(err.Error(), token.AccessToken) {
				t.Fatalf("called=%t err=%v", called, err)
			}
		})
	}
}

func TestSecretClientRejectsUnsafeOrAmbiguousResponses(t *testing.T) {
	large := strings.Repeat("s", maximumSecretResponseBytes+1)
	tests := map[string]*http.Response{
		"status":       secretResponse(http.StatusForbidden, "application/json", "", `{"error":"provider-secret-token"}`),
		"content type": secretResponse(http.StatusOK, "application/json", "", "provider-secret-token"),
		"parameters":   secretResponse(http.StatusOK, "application/octet-stream; charset=binary", "", "provider-secret-token"),
		"encoding":     secretResponse(http.StatusOK, "application/octet-stream", "gzip", "provider-secret-token"),
		"empty":        secretResponse(http.StatusOK, "application/octet-stream", "", ""),
		"oversized":    secretResponse(http.StatusOK, "application/octet-stream", "", large),
	}
	for name, response := range tests {
		t.Run(name, func(t *testing.T) {
			client := testSecretClient(&secretTokenSourceStub{token: validSecretServiceToken()}, roundTripFunc(func(*http.Request) (*http.Response, error) {
				return response, nil
			}))
			_, err := client.Use(t.Context(), validSecretUseRequest())
			if !errors.Is(err, domain.ErrCredentialUnavailable) || strings.Contains(err.Error(), "provider-secret-token") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestSecretClientRejectsInvalidScopeBeforeTokenExchange(t *testing.T) {
	tests := map[string]func(*domain.SecretUseRequest){
		"tenant":              func(request *domain.SecretUseRequest) { request.TenantID = "" },
		"user":                func(request *domain.SecretUseRequest) { request.UserID = "" },
		"runtime":             func(request *domain.SecretUseRequest) { request.RuntimeID = "" },
		"workspace":           func(request *domain.SecretUseRequest) { request.WorkspaceID = "" },
		"secret":              func(request *domain.SecretUseRequest) { request.SecretID = "../secret" },
		"grant":               func(request *domain.SecretUseRequest) { request.GrantID = "" },
		"route":               func(request *domain.SecretUseRequest) { request.RouteKey = "" },
		"route revision":      func(request *domain.SecretUseRequest) { request.RouteRevision = "" },
		"connection":          func(request *domain.SecretUseRequest) { request.ConnectionKey = "" },
		"connection revision": func(request *domain.SecretUseRequest) { request.ConnectionRevision = "" },
		"purpose":             func(request *domain.SecretUseRequest) { request.Purpose = "git_clone" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			tokens := &secretTokenSourceStub{token: validSecretServiceToken()}
			request := validSecretUseRequest()
			mutate(&request)
			client := testSecretClient(tokens, roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("network reached")
			}))
			_, err := client.Use(t.Context(), request)
			if !errors.Is(err, domain.ErrCredentialUnavailable) || tokens.calls != 0 {
				t.Fatalf("token calls=%d err=%v", tokens.calls, err)
			}
		})
	}
}

func TestNewSecretClientPinsEndpointAndHardensTransport(t *testing.T) {
	resolver := &countingSecretResolver{addresses: []netip.Addr{netip.MustParseAddr("10.20.30.40")}}
	dialReached := errors.New("dial reached")
	dialer := &dialerStub{err: dialReached}
	client, err := newSecretClient(
		t.Context(), SecretClientConfig{Endpoint: "https://secret.internal:31942"},
		&secretTokenSourceStub{}, resolver, dialer,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	if resolver.calls != 1 {
		t.Fatalf("DNS calls = %d", resolver.calls)
	}
	transport, ok := client.client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || !transport.DisableCompression || transport.TLSClientConfig.MinVersion != tls.VersionTLS12 ||
		transport.MaxResponseHeaderBytes != 16*1024 {
		t.Fatalf("transport = %#v", client.client.Transport)
	}
	redirect, _ := http.NewRequest(http.MethodGet, "https://other.internal", nil)
	if !errors.Is(client.client.CheckRedirect(redirect, nil), http.ErrUseLastResponse) {
		t.Fatal("redirect was allowed")
	}
	_, err = transport.DialContext(t.Context(), "tcp", "secret.internal:31942")
	if !errors.Is(err, dialReached) || dialer.address != "10.20.30.40:31942" {
		t.Fatalf("pinned dial address=%q err=%v", dialer.address, err)
	}
	dialer.address = ""
	_, err = transport.DialContext(t.Context(), "tcp", "other.internal:31942")
	if !errors.Is(err, ErrSecretClientConfiguration) || dialer.address != "" {
		t.Fatalf("unexpected host dial address=%q err=%v", dialer.address, err)
	}
}

func TestNewSecretClientRejectsUnsafeEndpointsAndDNSAnswers(t *testing.T) {
	tests := map[string]struct {
		config    SecretClientConfig
		addresses []netip.Addr
	}{
		"production http":     {config: SecretClientConfig{Endpoint: "http://secret.internal:31942"}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.8")}},
		"development https":   {config: SecretClientConfig{Endpoint: "https://localhost:31942", Development: true}, addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		"path":                {config: SecretClientConfig{Endpoint: "https://secret.internal:31942/base"}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.8")}},
		"query":               {config: SecretClientConfig{Endpoint: "https://secret.internal:31942?target=x"}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.8")}},
		"userinfo":            {config: SecretClientConfig{Endpoint: "https://user:secret@secret.internal:31942"}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.8")}},
		"production loopback": {config: SecretClientConfig{Endpoint: "https://secret.internal:31942"}, addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		"metadata":            {config: SecretClientConfig{Endpoint: "https://secret.internal:31942"}, addresses: []netip.Addr{netip.MustParseAddr("169.254.169.254")}},
		"cgnat":               {config: SecretClientConfig{Endpoint: "https://secret.internal:31942"}, addresses: []netip.Addr{netip.MustParseAddr("100.100.100.200")}},
		"aws ipv6 metadata":   {config: SecretClientConfig{Endpoint: "https://secret.internal:31942"}, addresses: []netip.Addr{netip.MustParseAddr("fd00:ec2::254")}},
		"mixed answer":        {config: SecretClientConfig{Endpoint: "https://secret.internal:31942"}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.8"), netip.MustParseAddr("169.254.169.254")}},
		"development private": {config: SecretClientConfig{Endpoint: "http://secret.internal:31942", Development: true}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.8")}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := newSecretClient(
				t.Context(), test.config, &secretTokenSourceStub{},
				&countingSecretResolver{addresses: test.addresses}, &dialerStub{},
			)
			if !errors.Is(err, ErrSecretClientConfiguration) || strings.Contains(err.Error(), test.config.Endpoint) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	development, err := newSecretClient(
		t.Context(), SecretClientConfig{Endpoint: "http://localhost:31942", Development: true}, &secretTokenSourceStub{},
		&countingSecretResolver{addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, &dialerStub{},
	)
	if err != nil {
		t.Fatalf("development loopback: %v", err)
	}
	development.CloseIdleConnections()
	dockerDevelopment, err := newSecretClient(
		t.Context(), SecretClientConfig{Endpoint: "http://secret:31942", Development: true, DevelopmentHost: "secret"},
		&secretTokenSourceStub{},
		&countingSecretResolver{addresses: []netip.Addr{netip.MustParseAddr("10.0.0.8")}}, &dialerStub{},
	)
	if err != nil {
		t.Fatalf("explicit local Docker service: %v", err)
	}
	dockerDevelopment.CloseIdleConnections()
}

func testSecretClient(tokens ServiceTokenSource, roundTripper http.RoundTripper) *SecretClient {
	endpoint, _ := url.Parse("https://secret.internal:31942")
	return &SecretClient{
		endpoint: endpoint,
		tokens:   tokens,
		client:   &http.Client{Transport: roundTripper},
		now:      func() time.Time { return secretClientTestNow },
	}
}

func validSecretUseRequest() domain.SecretUseRequest {
	return domain.SecretUseRequest{
		TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", WorkspaceID: "workspace-a",
		SecretID: "secret-a", GrantID: "grant-a",
		RouteKey: "route-a", RouteRevision: "route-revision-a",
		ConnectionKey: "connection-a", ConnectionRevision: "connection-revision-a", Purpose: "native_model_provider",
	}
}

func validSecretServiceToken() ServiceToken {
	return ServiceToken{
		AccessToken: "service-token-value", TenantID: "tenant-a", ApplicationKey: gatewayServiceApplication,
		Audience: secretServiceAudience, Grants: []ServiceGrant{{Resource: secretServiceResource, Action: secretServiceAction}},
		ExpiresAt: secretClientTestNow.Add(time.Minute),
	}
}

func secretResponse(status int, contentType, encoding, body string) *http.Response {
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

type secretTokenSourceStub struct {
	token   ServiceToken
	err     error
	request ServiceTokenRequest
	calls   int
}

func (stub *secretTokenSourceStub) Token(_ context.Context, request ServiceTokenRequest) (ServiceToken, error) {
	stub.calls++
	stub.request = request
	return stub.token, stub.err
}

type countingSecretResolver struct {
	addresses []netip.Addr
	err       error
	calls     int
}

func (resolver *countingSecretResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	resolver.calls++
	return append([]netip.Addr(nil), resolver.addresses...), resolver.err
}
