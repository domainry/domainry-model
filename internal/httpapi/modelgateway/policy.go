package modelgateway

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

const (
	managementBasePath       = "/api/model-management/v1"
	CredentialModeBearerOnly = "bearer_only"
	CSRFModeBearerOnly       = "not_applicable_bearer_only"
	readRequestsPerMinute    = int64(120)
	writeRequestsPerMinute   = int64(30)
)

type EndpointPolicy struct {
	ID                     string
	Method                 string
	Path                   string
	Capability             string
	AccessObject           string
	AccessAction           string
	BodyLimit              int64
	JSONBody               bool
	Write                  bool
	IdempotencyRequired    bool
	Reauthorization        bool
	CredentialMode         string
	CSRFMode               string
	RateLimitScope         string
	RateLimitRequests      int64
	RateLimitWindowSeconds int64
}

var managementEndpointPolicies = []EndpointPolicy{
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
	rateLimit := readRequestsPerMinute
	if write {
		rateLimit = writeRequestsPerMinute
	}
	return EndpointPolicy{
		ID: id, Method: method, Path: path, Capability: capability,
		AccessObject: capability[:separator], AccessAction: capability[separator+1:],
		BodyLimit: bodyLimit, JSONBody: bodyLimit > 0, Write: write,
		IdempotencyRequired: write, Reauthorization: write,
		CredentialMode: CredentialModeBearerOnly, CSRFMode: CSRFModeBearerOnly,
		RateLimitScope:    domain.ManagementRateLimitScopeTenantUserEndpoint,
		RateLimitRequests: rateLimit, RateLimitWindowSeconds: 60,
	}
}

func EndpointPolicies() []EndpointPolicy {
	return slices.Clone(managementEndpointPolicies)
}

func validateEndpointPolicies(values []EndpointPolicy) error {
	if len(values) == 0 {
		return errors.New("management endpoint policies are required")
	}
	ids, routes := map[string]struct{}{}, map[string]struct{}{}
	for _, value := range values {
		key := value.Method + " " + value.Path
		if strings.TrimSpace(value.ID) == "" || strings.TrimSpace(value.Capability) == "" ||
			strings.TrimSpace(value.AccessObject) == "" || value.AccessAction != "manage" && value.AccessAction != "read" ||
			value.Method != http.MethodGet && value.Method != http.MethodPost ||
			!strings.HasPrefix(value.Path, managementBasePath+"/") ||
			value.CredentialMode != CredentialModeBearerOnly || value.CSRFMode != CSRFModeBearerOnly ||
			(domain.ManagementRateLimitRequest{
				TenantID: "tenant-policy-validation", UserID: "user-policy-validation", EndpointPolicy: value.ID,
				Scope: value.RateLimitScope, MaximumRequests: value.RateLimitRequests, WindowSeconds: value.RateLimitWindowSeconds,
			}).Validate() != nil {
			return errors.New("management endpoint policy is invalid")
		}
		if _, duplicate := ids[value.ID]; duplicate {
			return errors.New("management endpoint policy ID is duplicated")
		}
		if _, duplicate := routes[key]; duplicate {
			return errors.New("management endpoint route is duplicated")
		}
		ids[value.ID], routes[key] = struct{}{}, struct{}{}
		if value.Write != (value.Method == http.MethodPost) || value.Write != value.IdempotencyRequired ||
			value.Write != value.Reauthorization || value.JSONBody != (value.BodyLimit > 0) {
			return errors.New("management endpoint write policy is incomplete")
		}
	}
	return nil
}
