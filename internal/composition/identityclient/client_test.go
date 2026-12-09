package identityclient

import (
	"net"
	"net/http"
	"net/netip"
	"testing"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestIdentityConfigRequiresGlobalExactAudienceAndSecureEndpoint(t *testing.T) {
	valid := Config{
		Endpoint: "https://identity.example.com", Issuer: "https://identity.example.com/runtime",
		Audience: domain.GatewayAudience, CatalogTenantID: "tenant-catalog",
	}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*Config){
		"http production":        func(value *Config) { value.Endpoint = "http://identity.example.com" },
		"wrong audience":         func(value *Config) { value.Audience = "praxis-secret" },
		"missing issuer":         func(value *Config) { value.Issuer = "" },
		"missing catalog tenant": func(value *Config) { value.CatalogTenantID = "" },
		"endpoint user info":     func(value *Config) { value.Endpoint = "https://user:secret@identity.example.com" },
		"endpoint query":         func(value *Config) { value.Endpoint = "https://identity.example.com?target=other" },
		"loopback production":    func(value *Config) { value.Endpoint = "https://127.0.0.1:31941" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			value := valid
			mutate(&value)
			if value.Validate() == nil {
				t.Fatal("invalid Identity config accepted")
			}
		})
	}
	development := valid
	development.Endpoint = "http://127.0.0.1:31941"
	development.Development = true
	if err := development.Validate(); err != nil {
		t.Fatalf("loopback development endpoint rejected: %v", err)
	}
}

func TestIdentityEnvironmentRejectsTenantPinnedBinding(t *testing.T) {
	t.Setenv("IDENTITY_ENDPOINT", "https://identity.example.com")
	t.Setenv("IDENTITY_ISSUER", "https://identity.example.com/runtime")
	t.Setenv("IDENTITY_AUDIENCE", domain.GatewayAudience)
	t.Setenv("PRAXIS_IDENTITY_CATALOG_TENANT_ID", "tenant-catalog")
	t.Setenv("IDENTITY_SERVICE_ACCESS_TOKEN", "service-token")
	if _, err := ConfigFromEnvironment(); err == nil {
		t.Fatal("static gateway Identity credential accepted")
	}
	t.Setenv("IDENTITY_SERVICE_ACCESS_TOKEN", "")
	t.Setenv("IDENTITY_TENANT_ID", "tenant-a")
	if _, err := ConfigFromEnvironment(); err == nil {
		t.Fatal("tenant-pinned gateway Identity binding accepted")
	}
	t.Setenv("IDENTITY_TENANT_ID", "")
	config, err := ConfigFromEnvironment()
	if err != nil || config.Audience != domain.GatewayAudience {
		t.Fatalf("global config=%#v error=%v", config, err)
	}
}

func TestIdentityTransportDisablesProxyRedirectAndUnsafeAddresses(t *testing.T) {
	endpoint, err := validatedEndpoint("https://identity.example.com", false, "")
	if err != nil {
		t.Fatal(err)
	}
	client, err := hardenedHTTPClient(endpoint, false, "")
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || transport.DialContext == nil || transport.TLSClientConfig == nil {
		t.Fatalf("transport=%#v", client.Transport)
	}
	if err := client.CheckRedirect(&http.Request{}, nil); err != http.ErrUseLastResponse {
		t.Fatalf("redirect error = %v", err)
	}
	for _, value := range []string{"0.0.0.0", "127.0.0.1", "169.254.169.254", "100.100.100.200", "::1", "fe80::1"} {
		if allowedIdentityAddress(netip.MustParseAddr(value), false, "identity.example.com", false) {
			t.Fatalf("unsafe address %s accepted", value)
		}
	}
	for _, value := range []string{"10.0.0.10", "172.16.1.10", "192.168.1.10", "8.8.8.8", "2606:4700:4700::1111"} {
		if !allowedIdentityAddress(netip.MustParseAddr(value), false, "identity.example.com", false) {
			t.Fatalf("valid exact Identity address %s rejected", value)
		}
	}
	if !allowedIdentityAddress(netip.MustParseAddr("127.0.0.1"), true, "127.0.0.1", false) ||
		allowedIdentityAddress(netip.MustParseAddr("8.8.8.8"), true, "127.0.0.1", false) ||
		!allowedIdentityAddress(netip.MustParseAddr("10.0.0.8"), true, "identity", true) {
		t.Fatal("development loopback policy is not pinned")
	}
	if _, _, err := net.SplitHostPort(endpoint.Host); err != nil {
		t.Fatalf("canonical endpoint host=%q: %v", endpoint.Host, err)
	}
}

func TestGatewayPermissionDefinitionsAreCanonicalAndLocalized(t *testing.T) {
	definitions := permissionDefinitions()
	if len(definitions) != 3 {
		t.Fatalf("definition count = %d", len(definitions))
	}
	request, err := identitysdk.NewPermissionReconcileRequest(permissionSourceOwner, "", definitions)
	if err != nil {
		t.Fatal(err)
	}
	if request.SourceOwner != permissionSourceOwner || request.SnapshotHash == "" {
		t.Fatalf("request=%#v", request)
	}
	expected := map[string]bool{
		domain.CapabilityConnectionManage: false,
		domain.CapabilityPricingManage:    false,
		domain.CapabilityRouteManage:      false,
	}
	for _, definition := range request.Definitions {
		if _, ok := expected[definition.PermissionKey]; !ok {
			t.Fatalf("unexpected permission %q", definition.PermissionKey)
		}
		expected[definition.PermissionKey] = true
		if definition.ScopeKind != "none" || definition.ObjectKey != "" || definition.GrantMode != "direct" ||
			definition.I18n["en"].Label == "" || definition.I18n["zh-CN"].Label == "" || definition.I18n["ja"].Label == "" {
			t.Fatalf("permission definition=%#v", definition)
		}
	}
	for permission, found := range expected {
		if !found {
			t.Fatalf("permission %q missing", permission)
		}
	}
}
