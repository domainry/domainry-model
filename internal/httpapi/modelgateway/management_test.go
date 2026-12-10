package modelgateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
	protocol "github.com/domainry/praxis-protocol/go/v9"
)

const managementTestOrigin = "https://console.example.com"

func TestManagementEndpointPoliciesAreCompleteAndBearerOnly(t *testing.T) {
	policies, err := buildEndpointPolicies([]string{managementTestOrigin})
	if err != nil || len(policies) != 10 {
		t.Fatalf("endpoint policy count = %d error=%v", len(policies), err)
	}
	if err := validateEndpointPolicies(policies); err != nil {
		t.Fatal(err)
	}
	for _, policy := range policies {
		if policy.CredentialMode != protocol.ManagementCredentialBearerOnly || policy.CSRF != protocol.ManagementCSRFNotApplicableBearerOnly {
			t.Fatalf("policy %#v does not declare bearer-only CSRF semantics", policy)
		}
		write := policy.Kind == protocol.ManagementEndpointWrite
		if write && (policy.Idempotency != protocol.ManagementIdempotencyRequired || !policy.Assurance.ReauthorizationRequired || !policy.CORS.RequireOrigin) {
			t.Fatalf("write policy %#v is missing a security gate", policy)
		}
		if policy.RateLimitScope != domain.ManagementRateLimitScopeTenantUserEndpoint || policy.RateLimit.MaximumRequests < 1 || policy.RateLimit.WindowSeconds != 60 {
			t.Fatalf("policy %#v is missing a management rate limit", policy)
		}
		if policy.ID == "connection.revoke" || policy.ID == "pricing.retire" {
			if policy.Body.MaximumBytes != 0 || policy.Body.ContentType != nil || policy.Body.StrictJSON {
				t.Fatalf("bodyless policy %#v declares a request body", policy)
			}
		}
	}
}

func TestEmployeeCatalogReturnsOnlyPublishedNonSensitiveProjection(t *testing.T) {
	application := newManagementTestApplication(t, domain.CapabilityCatalogRead)
	application.store.catalog = []domain.CatalogRoute{{
		TenantID: "tenant-a", RouteKey: "primary", RouteRevision: "route-1",
		Protocol: domain.ProtocolOpenAIResponses, Model: "gpt-5", MaxOutputTokens: 4096,
	}}

	response := application.serve(managementRequest(http.MethodGet, managementBasePath+"/catalog", ""))

	if response.Code != http.StatusOK || application.store.catalogTenant != "tenant-a" {
		t.Fatalf("status=%d tenant=%q body=%s", response.Code, application.store.catalogTenant, response.Body.String())
	}
	for _, forbidden := range []string{"tenant_id", "connection", "pricing", "credential", "upstream", "secret"} {
		if strings.Contains(strings.ToLower(response.Body.String()), forbidden) {
			t.Fatalf("catalog leaked %q: %s", forbidden, response.Body.String())
		}
	}
}

func TestManagementOriginsAreExactAndDevelopmentIsExplicit(t *testing.T) {
	origins, err := ParseAllowedOrigins("https://console.example.com, https://console.example.com:443", false)
	if err != nil || len(origins) != 1 || origins[0] != managementTestOrigin {
		t.Fatalf("origins=%v error=%v", origins, err)
	}
	for _, value := range []string{"*", "null", "https://console.example.com/path", "https://user@console.example.com", "http://console.example.com"} {
		if _, err := ParseAllowedOrigins(value, false); err == nil {
			t.Fatalf("unsafe origin %q accepted", value)
		}
	}
	if origins, err := ParseAllowedOrigins("http://127.0.0.1:5173", true); err != nil || len(origins) != 1 {
		t.Fatalf("development origin=%v error=%v", origins, err)
	}
}

func TestManagementPublishConnectionDerivesTenantFromIdentity(t *testing.T) {
	application := newManagementTestApplication(t, domain.CapabilityConnectionManage)
	body := `{"connection_key":"primary","connection_revision":"connection-1","provider":"openai","upstream":"https://api.openai.com","credential_secret_id":"secret-a","credential_grant_id":"grant-a","credential_purpose":"native_model_provider","auth_scheme":"bearer"}`
	response := application.serve(managementRequest(http.MethodPost, managementBasePath+"/connections", body))
	if response.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if application.store.publishConnectionCalls != 1 || application.store.connection.TenantID != "tenant-a" ||
		application.store.connectionMutation.Principal.TenantID != "tenant-a" ||
		application.store.connectionMutation.Principal.SubjectID != "user-a" {
		t.Fatalf("stored connection=%#v mutation=%#v", application.store.connection, application.store.connectionMutation)
	}
	if strings.Contains(response.Body.String(), "tenant_id") {
		t.Fatalf("tenant identifier leaked into response: %s", response.Body.String())
	}
	if application.authorization.calls != 1 || application.authorization.request.Access.ObjectKey != "model.connection" ||
		application.authorization.request.Access.Action != "manage" {
		t.Fatalf("reauthorization request=%#v", application.authorization.request)
	}

	withTenant := strings.TrimSuffix(body, "}") + `,"tenant_id":"tenant-b"}`
	response = application.serve(managementRequest(http.MethodPost, managementBasePath+"/connections", withTenant))
	if response.Code != http.StatusBadRequest || application.store.publishConnectionCalls != 1 {
		t.Fatalf("self-declared tenant status=%d calls=%d body=%s", response.Code, application.store.publishConnectionCalls, response.Body.String())
	}
}

func TestManagementSecurityChainFailsClosed(t *testing.T) {
	tests := []struct {
		name       string
		configure  func(*managementTestApplication, *http.Request)
		method     string
		path       string
		body       string
		status     int
		audit      string
		authCalls  int
		reauthCall int
	}{
		{
			name: "origin suffix", method: http.MethodPost, path: managementBasePath + "/connections", body: `{}`,
			configure: func(_ *managementTestApplication, request *http.Request) {
				request.Header.Set("Origin", managementTestOrigin+".evil.test")
			},
			status: http.StatusForbidden, audit: "cors_denied", authCalls: 0,
		},
		{
			name: "null origin", method: http.MethodPost, path: managementBasePath + "/connections", body: `{}`,
			configure: func(_ *managementTestApplication, request *http.Request) { request.Header.Set("Origin", "null") },
			status:    http.StatusForbidden, audit: "cors_denied", authCalls: 0,
		},
		{
			name: "cookie only", method: http.MethodGet, path: managementBasePath + "/connections",
			configure: func(_ *managementTestApplication, request *http.Request) {
				request.Header.Del("Authorization")
				request.Header.Set("Cookie", "session=ambient")
			},
			status: http.StatusUnauthorized, audit: "authorization_header_invalid", authCalls: 0,
		},
		{
			name: "duplicate authorization", method: http.MethodGet, path: managementBasePath + "/connections",
			configure: func(_ *managementTestApplication, request *http.Request) {
				request.Header.Add("Authorization", "Bearer attacker")
			},
			status: http.StatusUnauthorized, audit: "authorization_header_invalid", authCalls: 0,
		},
		{
			name: "ambient cookie with bearer", method: http.MethodGet, path: managementBasePath + "/connections",
			configure: func(_ *managementTestApplication, request *http.Request) {
				request.Header.Set("Cookie", "session=ambient")
			},
			status: http.StatusUnauthorized, audit: "authorization_header_invalid", authCalls: 0,
		},
		{
			name: "implicit head denied", method: http.MethodHead, path: managementBasePath + "/connections",
			status: http.StatusBadRequest, audit: "request_shape_invalid", authCalls: 0,
		},
		{
			name: "spoofed tenant", method: http.MethodGet, path: managementBasePath + "/connections",
			configure: func(_ *managementTestApplication, request *http.Request) {
				request.Header.Set("X-Tenant-ID", "tenant-b")
			},
			status: http.StatusBadRequest, audit: "request_shape_invalid", authCalls: 0,
		},
		{
			name: "missing capability", method: http.MethodGet, path: managementBasePath + "/connections",
			configure: func(application *managementTestApplication, _ *http.Request) {
				application.authenticator.principal = managementPrincipalFixture("")
			},
			status: http.StatusForbidden, audit: "authorization_denied", authCalls: 1, reauthCall: 0,
		},
		{
			name: "authentication error is redacted", method: http.MethodGet, path: managementBasePath + "/connections",
			configure: func(application *managementTestApplication, _ *http.Request) {
				application.authenticator.err = errors.New("provider leaked management-token")
			},
			status: http.StatusUnauthorized, audit: "authentication_failed", authCalls: 1, reauthCall: 0,
		},
		{
			name: "password change", method: http.MethodGet, path: managementBasePath + "/connections",
			configure: func(application *managementTestApplication, _ *http.Request) {
				application.authenticator.principal.MustChangePassword = true
			},
			status: http.StatusForbidden, audit: "password_change_required", authCalls: 1, reauthCall: 0,
		},
		{
			name: "decision subject confusion", method: http.MethodPost, path: managementBasePath + "/connections", body: `{}`,
			configure: func(application *managementTestApplication, _ *http.Request) {
				application.authorization.decision.UserID = "user-b"
			},
			status: http.StatusServiceUnavailable, audit: "reauthorization_invalid", authCalls: 1, reauthCall: 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application := newManagementTestApplication(t, domain.CapabilityConnectionManage)
			request := managementRequest(test.method, test.path, test.body)
			if test.configure != nil {
				test.configure(application, request)
			}
			response := application.serve(request)
			if response.Code != test.status {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if application.authenticator.calls != test.authCalls || application.authorization.calls != test.reauthCall {
				t.Fatalf("authenticate=%d reauthorize=%d", application.authenticator.calls, application.authorization.calls)
			}
			if len(application.auditor.events) != 1 || application.auditor.events[0].Reason != test.audit {
				t.Fatalf("audit events=%#v", application.auditor.events)
			}
			if response.Header().Get("Access-Control-Allow-Origin") != "" && strings.Contains(test.name, "origin") {
				t.Fatalf("denied origin received CORS permission: %q", response.Header().Get("Access-Control-Allow-Origin"))
			}
		})
	}
}

func TestManagementPreflightRequiresExactRouteOriginAndHeaders(t *testing.T) {
	application := newManagementTestApplication(t, domain.CapabilityConnectionManage)
	request := httptest.NewRequest(http.MethodOptions, managementBasePath+"/connections", nil)
	request.Header.Set("Origin", managementTestOrigin)
	request.Header.Set("Access-Control-Request-Method", http.MethodPost)
	request.Header.Set("Access-Control-Request-Headers", "authorization, content-type, idempotency-key")
	response := application.serve(request)
	if response.Code != http.StatusNoContent || response.Header().Get("Access-Control-Allow-Origin") != managementTestOrigin ||
		response.Header().Get("Access-Control-Allow-Credentials") != "" || application.authenticator.calls != 0 {
		t.Fatalf("preflight status=%d headers=%v", response.Code, response.Header())
	}
	routePreflight := httptest.NewRequest(http.MethodOptions, managementBasePath+"/routes", nil)
	routePreflight.Header.Set("Origin", managementTestOrigin)
	routePreflight.Header.Set("Access-Control-Request-Method", http.MethodPost)
	routePreflight.Header.Set("Access-Control-Request-Headers", "authorization, content-type, idempotency-key, if-match")
	routeResponse := application.serve(routePreflight)
	if routeResponse.Code != http.StatusNoContent ||
		routeResponse.Header().Get("Access-Control-Allow-Headers") != "Authorization, Content-Type, Idempotency-Key, If-Match" {
		t.Fatalf("route preflight status=%d headers=%v", routeResponse.Code, routeResponse.Header())
	}

	for name, mutate := range map[string]func(*http.Request){
		"unknown header": func(value *http.Request) {
			value.Header.Set("Access-Control-Request-Headers", "authorization, x-tenant-id")
		},
		"unknown route": func(value *http.Request) { value.URL.Path = managementBasePath + "/unknown" },
		"wrong method":  func(value *http.Request) { value.Header.Set("Access-Control-Request-Method", http.MethodDelete) },
	} {
		t.Run(name, func(t *testing.T) {
			value := request.Clone(request.Context())
			value.Header = request.Header.Clone()
			mutate(value)
			denied := application.serve(value)
			if denied.Code != http.StatusForbidden || denied.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("status=%d headers=%v", denied.Code, denied.Header())
			}
		})
	}
}

func TestManagementContentAndOutputContracts(t *testing.T) {
	validBody := `{"connection_key":"primary","connection_revision":"connection-1","provider":"openai","upstream":"https://api.openai.com","credential_secret_id":"secret-a","credential_grant_id":"grant-a","credential_purpose":"native_model_provider","auth_scheme":"bearer"}`
	tests := []struct {
		name      string
		body      string
		configure func(*http.Request)
	}{
		{name: "missing idempotency", body: validBody, configure: func(value *http.Request) { value.Header.Del("Idempotency-Key") }},
		{name: "content type parameter", body: validBody, configure: func(value *http.Request) { value.Header.Set("Content-Type", "application/json; charset=utf-8") }},
		{name: "unknown field", body: strings.TrimSuffix(validBody, "}") + `,"tenant_id":"tenant-b"}`},
		{name: "credential value", body: strings.TrimSuffix(validBody, "}") + `,"credential_value":"llm-secret-token"}`},
		{name: "trailing object", body: validBody + `{}`},
		{name: "oversized", body: `{"connection_key":"` + strings.Repeat("a", 17000) + `"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application := newManagementTestApplication(t, domain.CapabilityConnectionManage)
			request := managementRequest(http.MethodPost, managementBasePath+"/connections", test.body)
			if test.configure != nil {
				test.configure(request)
			}
			response := application.serve(request)
			if response.Code != http.StatusBadRequest || application.store.publishConnectionCalls != 0 {
				t.Fatalf("status=%d calls=%d body=%s", response.Code, application.store.publishConnectionCalls, response.Body.String())
			}
			for _, secret := range []string{"tenant-b", "management-token", "llm-secret-token", strings.Repeat("a", 100)} {
				if strings.Contains(response.Body.String(), secret) {
					t.Fatalf("response reflected input %q: %s", secret, response.Body.String())
				}
			}
		})
	}

	application := newManagementTestApplication(t, domain.CapabilityConnectionManage)
	request := managementRequest(http.MethodPost, managementBasePath+"/connections/primary/revisions/connection-1/revoke", `{}`)
	response := application.serve(request)
	if response.Code != http.StatusBadRequest || application.store.revokeConnectionCalls != 0 {
		t.Fatalf("bodyless action status=%d calls=%d", response.Code, application.store.revokeConnectionCalls)
	}
}

func TestManagementListUsesOpaqueTypedCursorAndRejectsCrossTenantBinding(t *testing.T) {
	application := newManagementTestApplication(t, domain.CapabilityConnectionManage)
	first := validManagementConnection("tenant-a", "primary", "connection-1")
	second := validManagementConnection("tenant-a", "secondary", "connection-2")
	application.store.connections = []domain.ProviderConnectionRevision{first, second}
	request := managementRequest(http.MethodGet, managementBasePath+"/connections?limit=1", "")
	response := application.serve(request)
	if response.Code != http.StatusOK || application.store.connectionTenant != "tenant-a" || application.store.connectionLimit != 2 {
		t.Fatalf("status=%d tenant=%q limit=%d body=%s", response.Code, application.store.connectionTenant, application.store.connectionLimit, response.Body.String())
	}
	var page listResponse[connectionResponse]
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatalf("page=%#v error=%v", page, err)
	}
	if strings.Contains(response.Body.String(), "tenant-a") {
		t.Fatalf("tenant leaked into page: %s", response.Body.String())
	}
	application.store.connections = nil
	response = application.serve(managementRequest(http.MethodGet, managementBasePath+"/connections?limit=1&cursor="+page.NextCursor, ""))
	if response.Code != http.StatusOK || application.store.connectionAfter.ConnectionKey != "primary" || application.store.connectionAfter.ConnectionRevision != "connection-1" {
		t.Fatalf("status=%d cursor=%#v body=%s", response.Code, application.store.connectionAfter, response.Body.String())
	}

	pricingCursor, err := encodePricingCursor(&handlers.PricingRevisionCursor{PricingRevision: "pricing-1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		"?tenant_id=tenant-b", "?cursor=" + pricingCursor, "?cursor=" + strings.Repeat("a", maximumEncodedCursorBytes+1), "?limit=1&limit=2",
	} {
		before := application.store.listConnectionCalls
		denied := application.serve(managementRequest(http.MethodGet, managementBasePath+"/connections"+query, ""))
		if denied.Code != http.StatusBadRequest || application.store.listConnectionCalls != before {
			t.Fatalf("query=%q status=%d calls=%d", query, denied.Code, application.store.listConnectionCalls)
		}
	}

	application.store.connections = []domain.ProviderConnectionRevision{validManagementConnection("tenant-b", "primary", "connection-1")}
	denied := application.serve(managementRequest(http.MethodGet, managementBasePath+"/connections", ""))
	if denied.Code != http.StatusForbidden || len(application.auditor.events) == 0 || application.auditor.events[len(application.auditor.events)-1].Reason != "domain_authorization_denied" {
		t.Fatalf("cross-tenant binding status=%d body=%s", denied.Code, denied.Body.String())
	}
}

func TestManagementAllMutationRoutesReachTypedCapabilities(t *testing.T) {
	tests := []struct {
		name       string
		capability string
		path       string
		body       string
		status     int
		etag       string
		calls      func(*managementStoreStub) int
	}{
		{
			name: "connection publish", capability: domain.CapabilityConnectionManage, path: managementBasePath + "/connections",
			body:   `{"connection_key":"primary","connection_revision":"connection-1","provider":"openai","upstream":"https://api.openai.com","credential_secret_id":"secret-a","credential_grant_id":"grant-a","credential_purpose":"native_model_provider","auth_scheme":"bearer"}`,
			status: http.StatusCreated, etag: `"1"`, calls: func(value *managementStoreStub) int { return value.publishConnectionCalls },
		},
		{
			name: "connection revoke", capability: domain.CapabilityConnectionManage, path: managementBasePath + "/connections/primary/revisions/connection-1/revoke",
			status: http.StatusOK, etag: `"2"`, calls: func(value *managementStoreStub) int { return value.revokeConnectionCalls },
		},
		{
			name: "pricing publish", capability: domain.CapabilityPricingManage, path: managementBasePath + "/pricing-revisions",
			body:   `{"pricing_revision":"pricing-1","currency":"USD","input_provider_micros_per_million":1,"output_provider_micros_per_million":1,"cache_read_provider_micros_per_million":1,"cache_write_provider_micros_per_million":1,"input_credit_units_per_million":1,"output_credit_units_per_million":1,"cache_read_credit_units_per_million":1,"cache_write_credit_units_per_million":1}`,
			status: http.StatusCreated, etag: `"1"`, calls: func(value *managementStoreStub) int { return value.publishPricingCalls },
		},
		{
			name: "pricing retire", capability: domain.CapabilityPricingManage, path: managementBasePath + "/pricing-revisions/pricing-1/retire",
			status: http.StatusOK, etag: `"2"`, calls: func(value *managementStoreStub) int { return value.retirePricingCalls },
		},
		{
			name: "route publish", capability: domain.CapabilityRouteManage, path: managementBasePath + "/routes",
			body:   `{"route_key":"primary","route_revision":"route-1","connection_key":"provider","connection_revision":"connection-1","pricing_revision":"pricing-1","protocol":"openai_responses","upstream_model":"gpt-5","max_request_bytes":1024,"max_output_tokens":128,"max_requests_per_minute":10,"max_concurrent_invocations":2,"max_invocation_duration_ms":1000}`,
			status: http.StatusCreated, etag: `"1"`, calls: func(value *managementStoreStub) int { return value.publishRouteCalls },
		},
		{
			name: "route disable", capability: domain.CapabilityRouteManage, path: managementBasePath + "/routes/primary/disable",
			body:   `{"disabled_route_revision":"route-2"}`,
			status: http.StatusOK, etag: `"2"`, calls: func(value *managementStoreStub) int { return value.disableRouteCalls },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application := newManagementTestApplication(t, test.capability)
			response := application.serve(managementRequest(http.MethodPost, test.path, test.body))
			if response.Code != test.status || test.calls(application.store) != 1 || response.Header().Get("ETag") != test.etag ||
				response.Header().Get("Access-Control-Expose-Headers") != "ETag, Idempotency-Replayed" {
				t.Fatalf("status=%d calls=%d etag=%q headers=%v body=%s", response.Code, test.calls(application.store), response.Header().Get("ETag"), response.Header(), response.Body.String())
			}
		})
	}
}

func TestManagementVersionPoliciesAndStrongETagParsing(t *testing.T) {
	expected := map[string]bool{
		"connection.revoke": true,
		"pricing.retire":    true,
		"route.publish":     true,
		"route.disable":     true,
	}
	for _, policy := range managementEndpointPolicyTemplates {
		if policy.ExpectedVersionRequired != expected[policy.ID] {
			t.Fatalf("policy %s expectedVersionRequired=%v", policy.ID, policy.ExpectedVersionRequired)
		}
	}

	for _, test := range []struct {
		name      string
		values    []string
		allowZero bool
		want      int64
		valid     bool
	}{
		{name: "create", values: []string{`"0"`}, allowZero: true, want: 0, valid: true},
		{name: "update", values: []string{`"12"`}, want: 12, valid: true},
		{name: "weak", values: []string{`W/"12"`}},
		{name: "unquoted", values: []string{"12"}},
		{name: "leading zero", values: []string{`"012"`}},
		{name: "overflow on increment", values: []string{`"9223372036854775807"`}},
		{name: "zero update", values: []string{`"0"`}},
		{name: "duplicate", values: []string{`"1"`, `"1"`}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/", nil)
			for _, value := range test.values {
				request.Header.Add("If-Match", value)
			}
			got, err := expectedRevision(request, test.allowZero)
			if test.valid && (err != nil || got != test.want) {
				t.Fatalf("revision=%d error=%v", got, err)
			}
			if !test.valid && !errors.Is(err, domain.ErrConfigurationInvalid) {
				t.Fatalf("revision=%d error=%v", got, err)
			}
		})
	}
}

func TestManagementRejectsMarkupInProviderModelIdentifier(t *testing.T) {
	application := newManagementTestApplication(t, domain.CapabilityRouteManage)
	body := `{"route_key":"primary","route_revision":"route-1","connection_key":"provider","connection_revision":"connection-1","pricing_revision":"pricing-1","protocol":"openai_responses","upstream_model":"<script>alert(1)</script>","max_request_bytes":1024,"max_output_tokens":128,"max_requests_per_minute":10,"max_concurrent_invocations":2,"max_invocation_duration_ms":1000}`
	response := application.serve(managementRequest(http.MethodPost, managementBasePath+"/routes", body))
	if response.Code != http.StatusBadRequest || application.store.publishRouteCalls != 0 || strings.Contains(response.Body.String(), "script") {
		t.Fatalf("status=%d calls=%d body=%s", response.Code, application.store.publishRouteCalls, response.Body.String())
	}
}

func TestManagementResponsesSetSecurityHeaders(t *testing.T) {
	application := newManagementTestApplication(t, domain.CapabilityConnectionManage)
	response := application.serve(managementRequest(http.MethodGet, managementBasePath+"/connections", ""))
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(response.Header().Get("Content-Security-Policy"), "default-src 'none'") ||
		response.Header().Get("X-XSS-Protection") != "" {
		t.Fatalf("security headers=%v", response.Header())
	}
}

func TestManagementRateLimitIsTenantUserEndpointScopedAndPrecedesReauthorization(t *testing.T) {
	application := newManagementTestApplication(t, domain.CapabilityConnectionManage)
	application.rateLimiter.decision = domain.ManagementRateLimitDecision{RetryAfter: 3500 * time.Millisecond}
	body := `{"connection_key":"primary","connection_revision":"connection-1","provider":"openai","upstream":"https://api.openai.com","credential_secret_id":"secret-a","credential_grant_id":"grant-a","credential_purpose":"native_model_provider","auth_scheme":"bearer"}`
	response := application.serve(managementRequest(http.MethodPost, managementBasePath+"/connections", body))
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "4" ||
		application.rateLimiter.calls != 1 || application.authorization.calls != 0 || application.store.publishConnectionCalls != 0 {
		t.Fatalf("status=%d retry=%q rate=%d reauthorize=%d writes=%d body=%s", response.Code, response.Header().Get("Retry-After"), application.rateLimiter.calls, application.authorization.calls, application.store.publishConnectionCalls, response.Body.String())
	}
	request := application.rateLimiter.request
	if request.TenantID != "tenant-a" || request.UserID != "user-a" || request.EndpointPolicy != "connection.publish" ||
		request.Scope != domain.ManagementRateLimitScopeTenantUserEndpoint || request.MaximumRequests != writeRequestsPerMinute || request.WindowSeconds != 60 {
		t.Fatalf("rate limit request=%#v", request)
	}
	if len(application.auditor.events) != 1 || application.auditor.events[0].Reason != "rate_limited" {
		t.Fatalf("audit events=%#v", application.auditor.events)
	}

	missingCapability := newManagementTestApplication(t, "")
	response = missingCapability.serve(managementRequest(http.MethodGet, managementBasePath+"/connections", ""))
	if response.Code != http.StatusForbidden || missingCapability.rateLimiter.calls != 0 {
		t.Fatalf("missing capability status=%d rate calls=%d", response.Code, missingCapability.rateLimiter.calls)
	}

	unavailable := newManagementTestApplication(t, domain.CapabilityConnectionManage)
	unavailable.rateLimiter.err = errors.New("database leaked sensitive DSN")
	response = unavailable.serve(managementRequest(http.MethodGet, managementBasePath+"/connections", ""))
	if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "DSN") ||
		len(unavailable.auditor.events) != 1 || unavailable.auditor.events[0].Reason != "rate_limit_unavailable" {
		t.Fatalf("unavailable status=%d body=%s events=%#v", response.Code, response.Body.String(), unavailable.auditor.events)
	}
}

type managementTestApplication struct {
	handler       http.Handler
	authenticator *managementAuthenticatorStub
	authorization *managementAuthorizationStub
	rateLimiter   *managementRateLimitStub
	store         *managementStoreStub
	auditor       *managementAuditStub
}

func newManagementTestApplication(t *testing.T, capability string) *managementTestApplication {
	t.Helper()
	principal := managementPrincipalFixture(capability)
	authenticator := &managementAuthenticatorStub{principal: principal}
	authorization := &managementAuthorizationStub{decision: identitysdk.AccessDecision{
		UserID: principal.UserID, ObjectKey: strings.TrimSuffix(capability, ".manage"), Action: "manage",
		Allowed: true, AuthorizationRevision: principal.AuthorizationRevision,
	}}
	store := &managementStoreStub{}
	auditor := &managementAuditStub{}
	rateLimiter := &managementRateLimitStub{decision: domain.ManagementRateLimitDecision{Allowed: true}}
	handler, err := NewManagement(Dependencies{
		Authenticator: authenticator, Authorization: authorization,
		Writer: store, Reader: store, Auditor: auditor, RateLimiter: rateLimiter,
		Clock: managementClock{now: time.Unix(1700000000, 0).UTC()}, AllowedOrigins: []string{managementTestOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &managementTestApplication{handler: handler, authenticator: authenticator, authorization: authorization, rateLimiter: rateLimiter, store: store, auditor: auditor}
}

func (application *managementTestApplication) serve(request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	application.handler.ServeHTTP(response, request)
	return response
}

func managementRequest(method, target, body string) *http.Request {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, target, reader)
	request.Header.Set("Authorization", "Bearer management-token")
	if method == http.MethodPost {
		request.Header.Set("Origin", managementTestOrigin)
		request.Header.Set("Idempotency-Key", "mutation-1")
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		switch {
		case target == managementBasePath+"/routes":
			request.Header.Set("If-Match", `"0"`)
		case strings.Contains(target, "/revoke"), strings.Contains(target, "/retire"), strings.Contains(target, "/disable"):
			request.Header.Set("If-Match", `"1"`)
		}
	}
	return request
}

func managementPrincipalFixture(capability string) identitysdk.Principal {
	principal := identitysdk.Principal{
		ContractVersion: identitysdk.PrincipalContextContractVersion, Known: true,
		TenantID: "tenant-a", UserID: "user-a", AuthorizationRevision: "revision-a",
	}
	if capability == "" {
		principal.AccessBundle = &identitysdk.AccessBundle{}
		return principal
	}
	separator := strings.LastIndexByte(capability, '.')
	resource, action := capability[:separator], capability[separator+1:]
	principal.AccessBundle = &identitysdk.AccessBundle{
		FunctionGrants: []identitysdk.FunctionGrant{{Resource: identitysdk.ResourceType(resource), Action: identitysdk.Action(action), Effect: identitysdk.EffectAllow}},
		DataPolicies:   []identitysdk.DataPolicy{{Resource: identitysdk.ResourceType(resource), Action: identitysdk.Action(action), Effect: identitysdk.EffectAllow}},
	}
	return principal
}

type managementAuthenticatorStub struct {
	principal identitysdk.Principal
	err       error
	calls     int
}

func (stub *managementAuthenticatorStub) Authenticate(_ context.Context, token string) (identitysdk.Principal, error) {
	stub.calls++
	if token != "management-token" {
		return identitysdk.Principal{}, errors.New("unexpected token")
	}
	return stub.principal, stub.err
}

type managementAuthorizationStub struct {
	decision identitysdk.AccessDecision
	err      error
	request  identitysdk.DecisionRequest
	calls    int
}

func (*managementAuthorizationStub) ResolveAccess(context.Context, identitysdk.AccessBundleRequest) (identitysdk.AccessBundle, error) {
	return identitysdk.AccessBundle{}, errors.New("unexpected ResolveAccess")
}

func (stub *managementAuthorizationStub) Reauthorize(_ context.Context, request identitysdk.DecisionRequest) (identitysdk.AccessDecision, error) {
	stub.calls++
	stub.request = request
	return stub.decision, stub.err
}

type managementStoreStub struct {
	catalog                []domain.CatalogRoute
	catalogTenant          string
	connection             domain.ProviderConnectionRevision
	connectionMutation     domain.ConfigurationMutation
	connections            []domain.ProviderConnectionRevision
	connectionTenant       string
	connectionAfter        handlers.ConnectionRevisionCursor
	connectionLimit        int
	publishConnectionCalls int
	revokeConnectionCalls  int
	listConnectionCalls    int
	publishPricingCalls    int
	retirePricingCalls     int
	publishRouteCalls      int
	disableRouteCalls      int
}

func (stub *managementStoreStub) ListPublishedCatalogRoutes(_ context.Context, tenant string, _ handlers.RouteCursor, _ int) ([]domain.CatalogRoute, error) {
	stub.catalogTenant = tenant
	return append([]domain.CatalogRoute(nil), stub.catalog...), nil
}

func (stub *managementStoreStub) PublishConnectionRevision(_ context.Context, value domain.ProviderConnectionRevision, mutation domain.ConfigurationMutation, _ time.Time) (bool, error) {
	stub.publishConnectionCalls++
	stub.connection, stub.connectionMutation = value, mutation
	return false, nil
}

func (stub *managementStoreStub) RevokeConnectionRevision(context.Context, string, string, string, int64, domain.ConfigurationMutation, time.Time) (bool, error) {
	stub.revokeConnectionCalls++
	return false, nil
}

func (stub *managementStoreStub) PublishPricingRevision(context.Context, domain.PricingRevisionRecord, domain.ConfigurationMutation, time.Time) (bool, error) {
	stub.publishPricingCalls++
	return false, nil
}

func (stub *managementStoreStub) RetirePricingRevision(context.Context, string, string, int64, domain.ConfigurationMutation, time.Time) (bool, error) {
	stub.retirePricingCalls++
	return false, nil
}

func (stub *managementStoreStub) PublishRoute(context.Context, domain.RouteDefinition, int64, domain.ConfigurationMutation, time.Time) (bool, error) {
	stub.publishRouteCalls++
	return false, nil
}

func (stub *managementStoreStub) DisableRoute(context.Context, string, string, string, int64, domain.ConfigurationMutation, time.Time) (bool, error) {
	stub.disableRouteCalls++
	return false, nil
}

func (stub *managementStoreStub) ListConnectionRevisions(_ context.Context, tenant string, after handlers.ConnectionRevisionCursor, limit int) ([]domain.ProviderConnectionRevision, error) {
	stub.listConnectionCalls++
	stub.connectionTenant, stub.connectionAfter, stub.connectionLimit = tenant, after, limit
	return append([]domain.ProviderConnectionRevision(nil), stub.connections...), nil
}

func (*managementStoreStub) ListPricingRevisions(context.Context, string, handlers.PricingRevisionCursor, int) ([]domain.PricingRevisionRecord, error) {
	return nil, nil
}

func (*managementStoreStub) ListRoutes(context.Context, string, handlers.RouteCursor, int) ([]domain.RouteDefinition, error) {
	return nil, nil
}

type managementAuditStub struct {
	events []domain.ManagementSecurityEvent
}

type managementRateLimitStub struct {
	request  domain.ManagementRateLimitRequest
	decision domain.ManagementRateLimitDecision
	err      error
	calls    int
}

func (stub *managementRateLimitStub) AllowManagementRequest(_ context.Context, request domain.ManagementRateLimitRequest) (domain.ManagementRateLimitDecision, error) {
	stub.calls++
	stub.request = request
	return stub.decision, stub.err
}

func (stub *managementAuditStub) RecordManagementSecurityEvent(_ context.Context, event domain.ManagementSecurityEvent) error {
	stub.events = append(stub.events, event)
	return nil
}

type managementClock struct{ now time.Time }

func (clock managementClock) Now() time.Time { return clock.now }

func validManagementConnection(tenant, key, revision string) domain.ProviderConnectionRevision {
	return domain.ProviderConnectionRevision{
		TenantID: tenant, ConnectionKey: key, ConnectionRevision: revision, Provider: "openai",
		Upstream: "https://api.openai.com", CredentialSecretID: "secret-a", CredentialGrantID: "grant-a",
		CredentialPurpose: "native_model_provider", AuthScheme: "bearer", Status: "active", Revision: 1,
	}
}
