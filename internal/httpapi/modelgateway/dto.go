package modelgateway

import domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"

type publishConnectionRequest struct {
	ConnectionKey      string `json:"connection_key"`
	ConnectionRevision string `json:"connection_revision"`
	Provider           string `json:"provider"`
	Upstream           string `json:"upstream"`
	CredentialSecretID string `json:"credential_secret_id"`
	CredentialGrantID  string `json:"credential_grant_id"`
	CredentialPurpose  string `json:"credential_purpose"`
	AuthScheme         string `json:"auth_scheme"`
	AuthHeaderName     string `json:"auth_header_name,omitempty"`
}

type connectionResponse struct {
	ConnectionKey      string `json:"connection_key"`
	ConnectionRevision string `json:"connection_revision"`
	Provider           string `json:"provider"`
	Upstream           string `json:"upstream"`
	CredentialSecretID string `json:"credential_secret_id"`
	CredentialGrantID  string `json:"credential_grant_id"`
	CredentialPurpose  string `json:"credential_purpose"`
	AuthScheme         string `json:"auth_scheme"`
	AuthHeaderName     string `json:"auth_header_name,omitempty"`
	Status             string `json:"status"`
	Revision           int64  `json:"revision"`
}

type pricingRequest struct {
	PricingRevision                    string `json:"pricing_revision"`
	Currency                           string `json:"currency"`
	InputProviderMicrosPerMillion      int64  `json:"input_provider_micros_per_million"`
	OutputProviderMicrosPerMillion     int64  `json:"output_provider_micros_per_million"`
	CacheReadProviderMicrosPerMillion  int64  `json:"cache_read_provider_micros_per_million"`
	CacheWriteProviderMicrosPerMillion int64  `json:"cache_write_provider_micros_per_million"`
	InputCreditUnitsPerMillion         int64  `json:"input_credit_units_per_million"`
	OutputCreditUnitsPerMillion        int64  `json:"output_credit_units_per_million"`
	CacheReadCreditUnitsPerMillion     int64  `json:"cache_read_credit_units_per_million"`
	CacheWriteCreditUnitsPerMillion    int64  `json:"cache_write_credit_units_per_million"`
}

type pricingResponse struct {
	pricingRequest
	Status   string `json:"status"`
	Revision int64  `json:"revision"`
}

type publishRouteRequest struct {
	RouteKey                    string          `json:"route_key"`
	RouteRevision               string          `json:"route_revision"`
	ConnectionKey               string          `json:"connection_key"`
	ConnectionRevision          string          `json:"connection_revision"`
	PricingRevision             string          `json:"pricing_revision"`
	Protocol                    domain.Protocol `json:"protocol"`
	UpstreamModel               string          `json:"upstream_model"`
	MaxRequestBytes             int64           `json:"max_request_bytes"`
	MaxOutputTokens             int64           `json:"max_output_tokens"`
	MaxRequestsPerMinute        int64           `json:"max_requests_per_minute"`
	MaxConcurrentInvocations    int64           `json:"max_concurrent_invocations"`
	MaxInvocationDurationMillis int64           `json:"max_invocation_duration_ms"`
}

type disableRouteRequest struct {
	DisabledRouteRevision string `json:"disabled_route_revision"`
}

type routeResponse struct {
	publishRouteRequest
	Status   string `json:"status"`
	Revision int64  `json:"revision"`
}

type mutationStatusResponse struct {
	Status   string `json:"status"`
	Revision int64  `json:"revision"`
}

type catalogRouteResponse struct {
	RouteKey        string          `json:"route_key"`
	RouteRevision   string          `json:"route_revision"`
	Protocol        domain.Protocol `json:"protocol"`
	Model           string          `json:"model"`
	MaxOutputTokens int64           `json:"max_output_tokens"`
}

type listResponse[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

func connectionDTO(value domain.ProviderConnectionRevision) connectionResponse {
	return connectionResponse{
		ConnectionKey: value.ConnectionKey, ConnectionRevision: value.ConnectionRevision,
		Provider: value.Provider, Upstream: value.Upstream, CredentialSecretID: value.CredentialSecretID,
		CredentialGrantID: value.CredentialGrantID, CredentialPurpose: value.CredentialPurpose,
		AuthScheme: value.AuthScheme, AuthHeaderName: value.AuthHeaderName, Status: value.Status,
		Revision: value.Revision,
	}
}

func pricingDTO(value domain.PricingRevisionRecord) pricingResponse {
	pricing := value.Pricing
	return pricingResponse{pricingRequest: pricingRequest{
		PricingRevision: pricing.PricingRevision, Currency: pricing.Currency,
		InputProviderMicrosPerMillion:      pricing.InputProviderMicrosPerMillion,
		OutputProviderMicrosPerMillion:     pricing.OutputProviderMicrosPerMillion,
		CacheReadProviderMicrosPerMillion:  pricing.CacheReadProviderMicrosPerMillion,
		CacheWriteProviderMicrosPerMillion: pricing.CacheWriteProviderMicrosPerMillion,
		InputCreditUnitsPerMillion:         pricing.InputCreditUnitsPerMillion,
		OutputCreditUnitsPerMillion:        pricing.OutputCreditUnitsPerMillion,
		CacheReadCreditUnitsPerMillion:     pricing.CacheReadCreditUnitsPerMillion,
		CacheWriteCreditUnitsPerMillion:    pricing.CacheWriteCreditUnitsPerMillion,
	}, Status: value.Status, Revision: value.Revision}
}

func routeDTO(value domain.RouteDefinition) routeResponse {
	return routeResponse{publishRouteRequest: publishRouteRequest{
		RouteKey: value.RouteKey, RouteRevision: value.RouteRevision,
		ConnectionKey: value.ConnectionKey, ConnectionRevision: value.ConnectionRevision,
		PricingRevision: value.PricingRevision, Protocol: value.Protocol, UpstreamModel: value.UpstreamModel,
		MaxRequestBytes: value.MaxRequestBytes, MaxOutputTokens: value.MaxOutputTokens,
		MaxRequestsPerMinute:        value.MaxRequestsPerMinute,
		MaxConcurrentInvocations:    value.MaxConcurrentInvocations,
		MaxInvocationDurationMillis: value.MaxInvocationDurationMillis,
	}, Status: value.Status, Revision: value.Revision}
}

func catalogRouteDTO(value domain.CatalogRoute) catalogRouteResponse {
	return catalogRouteResponse{
		RouteKey: value.RouteKey, RouteRevision: value.RouteRevision,
		Protocol: value.Protocol, Model: value.Model, MaxOutputTokens: value.MaxOutputTokens,
	}
}
