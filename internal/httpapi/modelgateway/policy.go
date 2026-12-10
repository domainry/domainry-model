package modelgateway

import (
	"errors"
	"net/http"
	"strings"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	protocol "github.com/domainry/praxis-protocol/go/v9"
)

const (
	managementBasePath     = "/api/model-management/v1"
	readRequestsPerMinute  = int64(120)
	writeRequestsPerMinute = int64(30)
	managementMinimumACR   = "identity.authenticated"
)

type EndpointPolicy struct {
	protocol.ManagementEndpointSecurityPolicy
	Capability     string
	RateLimitScope string
}

var managementEndpointPolicyTemplates = []EndpointPolicy{
	managementPolicy("catalog.list", http.MethodGet, managementBasePath+"/catalog", domain.CapabilityCatalogRead, 0),
	managementPolicy("connection.list", http.MethodGet, managementBasePath+"/connections", domain.CapabilityConnectionManage, 0),
	managementPolicy("connection.publish", http.MethodPost, managementBasePath+"/connections", domain.CapabilityConnectionManage, 16<<10),
	managementPolicy("connection.revoke", http.MethodPost, managementBasePath+"/connections/{connectionKey}/revisions/{connectionRevision}/revoke", domain.CapabilityConnectionManage, 0),
	managementPolicy("pricing.list", http.MethodGet, managementBasePath+"/pricing-revisions", domain.CapabilityPricingManage, 0),
	managementPolicy("pricing.publish", http.MethodPost, managementBasePath+"/pricing-revisions", domain.CapabilityPricingManage, 16<<10),
	managementPolicy("pricing.retire", http.MethodPost, managementBasePath+"/pricing-revisions/{pricingRevision}/retire", domain.CapabilityPricingManage, 0),
	managementPolicy("route.list", http.MethodGet, managementBasePath+"/routes", domain.CapabilityRouteManage, 0),
	managementPolicy("route.publish", http.MethodPost, managementBasePath+"/routes", domain.CapabilityRouteManage, 16<<10),
	managementPolicy("route.disable", http.MethodPost, managementBasePath+"/routes/{routeKey}/disable", domain.CapabilityRouteManage, 4<<10),
}

func managementPolicy(id, method, path, capability string, bodyLimit int64) EndpointPolicy {
	separator := strings.LastIndexByte(capability, '.')
	write := method == http.MethodPost
	protocolMethod := protocol.ManagementMethodGet
	kind := protocol.ManagementEndpointRead
	idempotency := protocol.ManagementIdempotencyNotApplicable
	rateLimit := readRequestsPerMinute
	allowedQueries := []string{"cursor", "limit"}
	body := protocol.ManagementBodyPolicy{DTOPolicyID: id + ".v1"}
	if write {
		protocolMethod = protocol.ManagementMethodPost
		kind = protocol.ManagementEndpointWrite
		idempotency = protocol.ManagementIdempotencyRequired
		rateLimit = writeRequestsPerMinute
		allowedQueries = []string{}
		if bodyLimit > 0 {
			contentType := "application/json"
			body = protocol.ManagementBodyPolicy{
				MaximumBytes: uint64(bodyLimit), ContentType: &contentType, StrictJSON: true,
				DTOPolicyID: id + ".v1", Fields: managementFields(id),
			}
		}
	}
	return EndpointPolicy{
		ManagementEndpointSecurityPolicy: protocol.ManagementEndpointSecurityPolicy{
			ContractVersion: protocol.ManagementEndpointSecurityContractVersion,
			ID:              id, Kind: kind, Method: protocolMethod, PathPattern: path, Audience: domain.GatewayAudience,
			ExactPermission: protocol.ManagementPermission{Resource: capability[:separator], Action: capability[separator+1:]},
			Assurance: protocol.ManagementAssurancePolicy{
				MinimumACR: managementMinimumACR, ReauthorizationRequired: write,
			},
			CredentialMode:         protocol.ManagementCredentialBearerOnly,
			CORS:                   protocol.ManagementCORSPolicy{Mode: protocol.ManagementCORSExactOrigins, RequireOrigin: write},
			CSRF:                   protocol.ManagementCSRFNotApplicableBearerOnly,
			AllowedQueryParameters: allowedQueries, Body: body, Idempotency: idempotency,
			ExpectedVersionRequired: expectedVersionRequired(id),
			RateLimit:               protocol.ManagementRateLimitPolicy{MaximumRequests: uint64(rateLimit), WindowSeconds: 60},
			Audit:                   protocol.ManagementAuditPolicy{SuccessEvent: id + ".succeeded", RejectionEvent: "model.management.rejected"},
		},
		Capability: capability, RateLimitScope: domain.ManagementRateLimitScopeTenantUserEndpoint,
	}
}

func expectedVersionRequired(id string) bool {
	switch id {
	case "connection.revoke", "pricing.retire", "route.publish", "route.disable":
		return true
	default:
		return false
	}
}

func managementFields(id string) []protocol.ManagementFieldPolicy {
	field := func(pointer string, kind protocol.ManagementContentKind, required bool, maximum uint64) protocol.ManagementFieldPolicy {
		minimum := uint64(0)
		if required {
			minimum = 1
		}
		return protocol.ManagementFieldPolicy{
			JSONPointer: pointer, Kind: kind, Required: required, MinimumBytes: minimum, MaximumBytes: maximum,
		}
	}
	enumeration := func(pointer string, required bool, values ...string) protocol.ManagementFieldPolicy {
		value := field(pointer, protocol.ManagementContentEnum, required, 64)
		value.AllowedValues = append([]string(nil), values...)
		return value
	}
	switch id {
	case "connection.publish":
		upstream := field("/upstream", protocol.ManagementContentURL, true, 2048)
		upstream.AllowedSchemes = []string{"https"}
		return []protocol.ManagementFieldPolicy{
			field("/connection_key", protocol.ManagementContentOpaqueID, true, 191),
			field("/connection_revision", protocol.ManagementContentOpaqueID, true, 191),
			field("/provider", protocol.ManagementContentOpaqueID, true, 191),
			upstream,
			field("/credential_secret_id", protocol.ManagementContentOpaqueID, true, 191),
			field("/credential_grant_id", protocol.ManagementContentOpaqueID, true, 191),
			enumeration("/credential_purpose", true, "native_model_provider"),
			enumeration("/auth_scheme", true, "bearer", "x_api_key", "custom_header"),
			field("/auth_header_name", protocol.ManagementContentOpaqueID, false, 191),
		}
	case "pricing.publish":
		return []protocol.ManagementFieldPolicy{
			field("/pricing_revision", protocol.ManagementContentOpaqueID, true, 200),
			enumeration("/currency", true, "USD", "CNY"),
		}
	case "route.publish":
		return []protocol.ManagementFieldPolicy{
			field("/route_key", protocol.ManagementContentOpaqueID, true, 191),
			field("/route_revision", protocol.ManagementContentOpaqueID, true, 191),
			field("/connection_key", protocol.ManagementContentOpaqueID, true, 191),
			field("/connection_revision", protocol.ManagementContentOpaqueID, true, 191),
			field("/pricing_revision", protocol.ManagementContentOpaqueID, true, 200),
			enumeration("/protocol", true, string(domain.ProtocolOpenAIResponses), string(domain.ProtocolOpenAIChat), string(domain.ProtocolAnthropic)),
			field("/upstream_model", protocol.ManagementContentPlainText, true, 256),
		}
	case "route.disable":
		return []protocol.ManagementFieldPolicy{
			field("/disabled_route_revision", protocol.ManagementContentOpaqueID, true, 191),
		}
	default:
		return []protocol.ManagementFieldPolicy{}
	}
}

func buildEndpointPolicies(origins []string) ([]EndpointPolicy, error) {
	values := cloneEndpointPolicies(managementEndpointPolicyTemplates)
	securityPolicies := make([]protocol.ManagementEndpointSecurityPolicy, len(values))
	for index := range values {
		values[index].CORS.AllowedOrigins = append([]string(nil), origins...)
		securityPolicies[index] = values[index].ManagementEndpointSecurityPolicy
	}
	if err := (protocol.ManagementSecurityAPISchema{Policies: securityPolicies}).Validate(); err != nil {
		return nil, errors.New("model management endpoint security policies are invalid")
	}
	if err := validateEndpointPolicies(values); err != nil {
		return nil, err
	}
	return values, nil
}

func validateEndpointPolicies(values []EndpointPolicy) error {
	if len(values) != len(managementEndpointPolicyTemplates) {
		return errors.New("model management endpoint policies are incomplete")
	}
	for _, value := range values {
		permission := value.ExactPermission.Resource + "." + value.ExactPermission.Action
		if value.Capability == "" || permission != value.Capability || value.Audience != domain.GatewayAudience ||
			(domain.ManagementRateLimitRequest{
				TenantID: "tenant-policy-validation", UserID: "user-policy-validation", EndpointPolicy: value.ID,
				Scope: value.RateLimitScope, MaximumRequests: int64(value.RateLimit.MaximumRequests),
				WindowSeconds: int64(value.RateLimit.WindowSeconds),
			}).Validate() != nil {
			return errors.New("model management endpoint policy is invalid")
		}
	}
	return nil
}

func cloneEndpointPolicies(source []EndpointPolicy) []EndpointPolicy {
	result := make([]EndpointPolicy, len(source))
	for index, policy := range source {
		policy.CORS.AllowedOrigins = append([]string(nil), policy.CORS.AllowedOrigins...)
		policy.AllowedQueryParameters = append([]string(nil), policy.AllowedQueryParameters...)
		policy.Body.Fields = append([]protocol.ManagementFieldPolicy(nil), policy.Body.Fields...)
		for fieldIndex := range policy.Body.Fields {
			field := &policy.Body.Fields[fieldIndex]
			field.AllowedValues = append([]string(nil), field.AllowedValues...)
			field.AllowedSchemes = append([]string(nil), field.AllowedSchemes...)
			field.AllowedOrigins = append([]string(nil), field.AllowedOrigins...)
		}
		result[index] = policy
	}
	return result
}
