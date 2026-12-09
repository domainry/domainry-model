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

var controlWorkspaceClientTestNow = time.Date(2026, time.December, 10, 9, 0, 0, 0, time.UTC)

func TestControlWorkspaceClientUsesPrincipalScopeWithoutSendingTenant(t *testing.T) {
	tokens := &secretTokenSourceStub{token: validControlWorkspaceServiceToken()}
	client := testControlWorkspaceClient(tokens, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || request.URL.Path != controlWorkspaceResolutionPath ||
			request.Header.Get("Authorization") != "Bearer service-token-value" ||
			request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Accept") != "application/json" {
			t.Fatalf("request=%s headers=%v", request.URL.String(), request.Header)
		}
		content, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if json.Unmarshal(content, &payload) != nil || payload["user_id"] != "user-a" ||
			payload["runtime_id"] != "runtime-a" || payload["workspace_id"] != "workspace-a" {
			t.Fatalf("payload=%s", content)
		}
		for _, forbidden := range []string{"tenant_id", "authorization_revision", "prompt", "secret"} {
			if _, exists := payload[forbidden]; exists {
				t.Fatalf("payload contains forbidden field %q: %s", forbidden, content)
			}
		}
		return controlWorkspaceResponseFor(http.StatusOK, `{"tenant_id":"tenant-a","user_id":"user-a","runtime_id":"runtime-a","workspace_id":"workspace-a"}`), nil
	}))
	if err := client.Authorize(t.Context(), validControlWorkspacePrincipal(), "workspace-a"); err != nil {
		t.Fatal(err)
	}
	want := ServiceTokenRequest{
		TenantID: "tenant-a", Audience: controlServiceAudience,
		Grants: []ServiceGrant{{Resource: controlWorkspaceResource, Action: controlWorkspaceAction}},
	}
	if tokens.calls != 1 || !reflect.DeepEqual(tokens.request, want) {
		t.Fatalf("token request=%#v calls=%d", tokens.request, tokens.calls)
	}
}

func TestControlWorkspaceClientRejectsMismatchedOrAmbiguousBinding(t *testing.T) {
	responses := map[string]string{
		"tenant":    `{"tenant_id":"tenant-b","user_id":"user-a","runtime_id":"runtime-a","workspace_id":"workspace-a"}`,
		"user":      `{"tenant_id":"tenant-a","user_id":"user-b","runtime_id":"runtime-a","workspace_id":"workspace-a"}`,
		"runtime":   `{"tenant_id":"tenant-a","user_id":"user-a","runtime_id":"runtime-b","workspace_id":"workspace-a"}`,
		"workspace": `{"tenant_id":"tenant-a","user_id":"user-a","runtime_id":"runtime-a","workspace_id":"workspace-b"}`,
		"unknown":   `{"tenant_id":"tenant-a","user_id":"user-a","runtime_id":"runtime-a","workspace_id":"workspace-a","secret":"provider-token"}`,
		"duplicate": `{"tenant_id":"tenant-a","tenant_id":"tenant-b","user_id":"user-a","runtime_id":"runtime-a","workspace_id":"workspace-a"}`,
	}
	for name, body := range responses {
		t.Run(name, func(t *testing.T) {
			client := testControlWorkspaceClient(
				&secretTokenSourceStub{token: validControlWorkspaceServiceToken()},
				roundTripFunc(func(*http.Request) (*http.Response, error) {
					return controlWorkspaceResponseFor(http.StatusOK, body), nil
				}),
			)
			err := client.Authorize(t.Context(), validControlWorkspacePrincipal(), "workspace-a")
			if !errors.Is(err, domain.ErrForbidden) || strings.Contains(err.Error(), "provider-token") {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestControlWorkspaceClientRejectsTokenMismatchBeforeNetwork(t *testing.T) {
	mutations := map[string]func(*ServiceToken){
		"tenant":      func(token *ServiceToken) { token.TenantID = "tenant-b" },
		"application": func(token *ServiceToken) { token.ApplicationKey = "praxis-node" },
		"audience":    func(token *ServiceToken) { token.Audience = "praxis-secret" },
		"grant":       func(token *ServiceToken) { token.Grants[0].Action = "manage" },
		"expired":     func(token *ServiceToken) { token.ExpiresAt = controlWorkspaceClientTestNow },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			token := validControlWorkspaceServiceToken()
			mutate(&token)
			networkCalls := 0
			client := testControlWorkspaceClient(&secretTokenSourceStub{token: token}, roundTripFunc(func(*http.Request) (*http.Response, error) {
				networkCalls++
				return nil, errors.New("network must not be called")
			}))
			err := client.Authorize(t.Context(), validControlWorkspacePrincipal(), "workspace-a")
			if !errors.Is(err, domain.ErrForbidden) || networkCalls != 0 {
				t.Fatalf("network_calls=%d error=%v", networkCalls, err)
			}
		})
	}
}

func TestNewControlWorkspaceClientPinsEndpointAndRejectsUnsafeConfiguration(t *testing.T) {
	resolver := &countingSecretResolver{addresses: []netip.Addr{netip.MustParseAddr("10.0.0.10")}}
	client, err := newControlWorkspaceClient(
		t.Context(), ControlWorkspaceClientConfig{Endpoint: "https://control.internal:31900"},
		&secretTokenSourceStub{}, resolver, &dialerStub{},
	)
	if err != nil || resolver.calls != 1 {
		t.Fatalf("client=%#v resolver_calls=%d error=%v", client, resolver.calls, err)
	}
	client.CloseIdleConnections()

	tests := map[string]struct {
		config    ControlWorkspaceClientConfig
		addresses []netip.Addr
	}{
		"production http":     {config: ControlWorkspaceClientConfig{Endpoint: "http://control.internal:31900"}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.10")}},
		"path":                {config: ControlWorkspaceClientConfig{Endpoint: "https://control.internal:31900/base"}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.10")}},
		"userinfo":            {config: ControlWorkspaceClientConfig{Endpoint: "https://user:secret@control.internal:31900"}, addresses: []netip.Addr{netip.MustParseAddr("10.0.0.10")}},
		"loopback production": {config: ControlWorkspaceClientConfig{Endpoint: "https://control.internal:31900"}, addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		"metadata":            {config: ControlWorkspaceClientConfig{Endpoint: "https://control.internal:31900"}, addresses: []netip.Addr{netip.MustParseAddr("169.254.169.254")}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := newControlWorkspaceClient(
				t.Context(), test.config, &secretTokenSourceStub{},
				&countingSecretResolver{addresses: test.addresses}, &dialerStub{},
			)
			if !errors.Is(err, ErrControlWorkspaceClientConfiguration) || strings.Contains(err.Error(), test.config.Endpoint) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func testControlWorkspaceClient(tokens ServiceTokenSource, roundTripper http.RoundTripper) *ControlWorkspaceClient {
	endpoint, _ := url.Parse("https://control.internal:31900")
	return &ControlWorkspaceClient{
		endpoint: endpoint, tokens: tokens, client: &http.Client{Transport: roundTripper},
		now: func() time.Time { return controlWorkspaceClientTestNow },
	}
}

func validControlWorkspacePrincipal() domain.RuntimePrincipal {
	return domain.RuntimePrincipal{
		Type: domain.PrincipalRuntime, TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a",
		AuthorizationRevision: "authorization-a", Capabilities: map[string]struct{}{domain.CapabilityInvoke: {}},
	}
}

func validControlWorkspaceServiceToken() ServiceToken {
	return ServiceToken{
		AccessToken: "service-token-value", TenantID: "tenant-a", ApplicationKey: gatewayServiceApplication,
		Audience:  controlServiceAudience,
		Grants:    []ServiceGrant{{Resource: controlWorkspaceResource, Action: controlWorkspaceAction}},
		ExpiresAt: controlWorkspaceClientTestNow.Add(time.Minute),
	}
}

func controlWorkspaceResponseFor(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}
