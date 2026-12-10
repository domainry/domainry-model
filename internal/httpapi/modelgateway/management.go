package modelgateway

import (
	"context"
	"errors"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	identityhttp "github.com/domainry/domainry-identity-sdk/httpmiddleware"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
	protocol "github.com/domainry/praxis-protocol/go/v9"
	"github.com/domainry/praxis-protocol/go/v9/managementhttp"
)

type ConfigurationWriter interface {
	handlers.PublishConnectionCapabilities
	handlers.RevokeConnectionCapabilities
	handlers.PublishPricingCapabilities
	handlers.RetirePricingCapabilities
	handlers.PublishRouteCapabilities
	handlers.DisableRouteCapabilities
}

type ConfigurationReader interface {
	handlers.ListCatalogCapabilities
	handlers.ListConnectionRevisionsCapabilities
	handlers.ListPricingRevisionsCapabilities
	handlers.ListRoutesCapabilities
}

type ManagementSecurityAuditor interface {
	RecordManagementSecurityEvent(context.Context, domain.ManagementSecurityEvent) error
}

type ManagementRateLimiter interface {
	AllowManagementRequest(context.Context, domain.ManagementRateLimitRequest) (domain.ManagementRateLimitDecision, error)
}

type Dependencies struct {
	Authenticator  identitysdk.PrincipalAuthenticator
	Authorization  identitysdk.Authorization
	Writer         ConfigurationWriter
	Reader         ConfigurationReader
	Auditor        ManagementSecurityAuditor
	RateLimiter    ManagementRateLimiter
	Clock          handlers.Clock
	AllowedOrigins []string
	Development    bool
}

type managementHandler struct {
	transport     http.Handler
	security      *identityhttp.Middleware
	authorization identitysdk.Authorization
	writer        ConfigurationWriter
	reader        ConfigurationReader
	auditor       ManagementSecurityAuditor
	rateLimiter   ManagementRateLimiter
	clock         handlers.Clock
}

func NewManagement(dependencies Dependencies) (http.Handler, error) {
	if dependencies.Authenticator == nil || dependencies.Authorization == nil || dependencies.Writer == nil ||
		dependencies.Reader == nil || dependencies.Auditor == nil || dependencies.RateLimiter == nil || dependencies.Clock == nil {
		return nil, errors.New("model management dependencies are required")
	}
	allowedOriginSet := make(map[string]struct{}, len(dependencies.AllowedOrigins))
	for _, raw := range dependencies.AllowedOrigins {
		origin, err := canonicalOrigin(raw, dependencies.Development)
		if err != nil {
			return nil, err
		}
		allowedOriginSet[origin] = struct{}{}
	}
	if len(allowedOriginSet) == 0 {
		return nil, errors.New("model management origins are required")
	}
	allowedOrigins := make([]string, 0, len(allowedOriginSet))
	for origin := range allowedOriginSet {
		allowedOrigins = append(allowedOrigins, origin)
	}
	sort.Strings(allowedOrigins)
	policies, err := buildEndpointPolicies(allowedOrigins)
	if err != nil {
		return nil, err
	}
	handler := &managementHandler{
		authorization: dependencies.Authorization,
		writer:        dependencies.Writer, reader: dependencies.Reader, auditor: dependencies.Auditor,
		rateLimiter: dependencies.RateLimiter, clock: dependencies.Clock,
	}
	security, err := identityhttp.New(dependencies.Authenticator, identityhttp.WithErrorWriter(handler.identityError))
	if err != nil {
		return nil, err
	}
	handler.security = security
	securityPolicies := make([]protocol.ManagementEndpointSecurityPolicy, len(policies))
	for index, policy := range policies {
		securityPolicies[index] = policy.ManagementEndpointSecurityPolicy
	}
	registry, err := managementhttp.New(managementhttp.Config{
		Policies: securityPolicies,
		Observe:  handler.observeTransportRejection,
		Principal: func(ctx context.Context) managementhttp.PrincipalFacts {
			principal, ok := identitysdk.PrincipalFromContext(ctx)
			if !ok {
				return managementhttp.PrincipalFacts{}
			}
			return managementhttp.PrincipalFacts{
				TenantID: principal.TenantID, UserID: principal.UserID, AuthorizationRevision: principal.AuthorizationRevision,
			}
		},
		Reject: writeTransportRejection,
	})
	if err != nil {
		return nil, err
	}
	for _, policy := range policies {
		endpoint, err := handler.endpoint(policy)
		if err != nil {
			return nil, err
		}
		if policy.Assurance.ReauthorizationRequired {
			endpoint = handler.requireReauthorization(policy, endpoint)
		}
		endpoint = handler.enforceRateLimit(policy, endpoint)
		endpoint = handler.requireCapability(policy, endpoint)
		endpoint = handler.requirePasswordChanged(endpoint)
		endpoint = security.Authenticate(endpoint)
		endpoint = handler.withPolicy(policy, endpoint)
		if err := registry.Handle(policy.ID, endpoint); err != nil {
			return nil, err
		}
	}
	handler.transport, err = registry.Handler()
	if err != nil {
		return nil, err
	}
	return handler, nil
}

func (handler *managementHandler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	handler.transport.ServeHTTP(response, request)
}

func (handler *managementHandler) endpoint(policy EndpointPolicy) (http.Handler, error) {
	var endpoint http.HandlerFunc
	switch policy.ID {
	case "catalog.list":
		endpoint = handler.listCatalog
	case "connection.list":
		endpoint = handler.listConnections
	case "connection.publish":
		endpoint = handler.publishConnection
	case "connection.revoke":
		endpoint = handler.revokeConnection
	case "pricing.list":
		endpoint = handler.listPricing
	case "pricing.publish":
		endpoint = handler.publishPricing
	case "pricing.retire":
		endpoint = handler.retirePricing
	case "route.list":
		endpoint = handler.listRoutes
	case "route.publish":
		endpoint = handler.publishRoute
	case "route.disable":
		endpoint = handler.disableRoute
	default:
		return nil, errors.New("management endpoint policy has no handler")
	}
	return endpoint, nil
}

func (handler *managementHandler) listCatalog(response http.ResponseWriter, request *http.Request) {
	pageRequest, err := routePageRequest(request)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	principal, err := catalogPrincipal(request)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	page, err := handlers.ListCatalog(request.Context(), handler.reader, principal, pageRequest)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	next, err := encodeRouteCursor(page.Next)
	if err != nil {
		writeError(response, http.StatusInternalServerError, "internal_error")
		return
	}
	items := make([]catalogRouteResponse, len(page.Items))
	for index, item := range page.Items {
		items[index] = catalogRouteDTO(item)
	}
	writeJSON(response, http.StatusOK, listResponse[catalogRouteResponse]{Items: items, NextCursor: next})
}

func (handler *managementHandler) listConnections(response http.ResponseWriter, request *http.Request) {
	pageRequest, err := connectionPageRequest(request)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	principal, err := managementPrincipal(request, domain.CapabilityConnectionManage)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	page, err := handlers.ListConnectionRevisions(request.Context(), handler.reader, principal, pageRequest)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	next, err := encodeConnectionCursor(page.Next)
	if err != nil {
		writeError(response, http.StatusInternalServerError, "internal_error")
		return
	}
	items := make([]connectionResponse, len(page.Items))
	for index, item := range page.Items {
		items[index] = connectionDTO(item)
	}
	writeJSON(response, http.StatusOK, listResponse[connectionResponse]{Items: items, NextCursor: next})
}

func (handler *managementHandler) publishConnection(response http.ResponseWriter, request *http.Request) {
	policy := endpointPolicyFromContext(request.Context())
	var input publishConnectionRequest
	if err := managementhttp.DecodeStrictJSON(request, policy.ManagementEndpointSecurityPolicy, &input); err != nil {
		handler.reject(response, request, http.StatusBadRequest, "invalid_request", "content_contract_invalid")
		return
	}
	principal, err := managementPrincipal(request, domain.CapabilityConnectionManage)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	connection, replayed, err := handlers.PublishConnection(
		request.Context(), handler.writer, handler.clock, principal,
		handlers.PublishConnectionCommand{
			MutationID:    strings.TrimSpace(request.Header.Get("Idempotency-Key")),
			ConnectionKey: input.ConnectionKey, ConnectionRevision: input.ConnectionRevision,
			Provider: input.Provider, Upstream: input.Upstream,
			CredentialSecretID: input.CredentialSecretID, CredentialGrantID: input.CredentialGrantID,
			CredentialPurpose: input.CredentialPurpose, AuthScheme: input.AuthScheme,
			AuthHeaderName: input.AuthHeaderName,
		},
	)
	handler.writeVersionedMutationResult(
		response, request, http.StatusCreated, connectionDTO(connection), connection.Revision, replayed, err,
	)
}

func (handler *managementHandler) revokeConnection(response http.ResponseWriter, request *http.Request) {
	expectedRevision, err := expectedRevision(request, false)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	principal, err := managementPrincipal(request, domain.CapabilityConnectionManage)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	revision, replayed, err := handlers.RevokeConnection(
		request.Context(), handler.writer, handler.clock, principal,
		handlers.RevokeConnectionCommand{
			MutationID:    strings.TrimSpace(request.Header.Get("Idempotency-Key")),
			ConnectionKey: request.PathValue("connectionKey"), ConnectionRevision: request.PathValue("connectionRevision"),
			ExpectedRevision: expectedRevision,
		},
	)
	handler.writeVersionedMutationResult(
		response, request, http.StatusOK, mutationStatusResponse{Status: "revoked", Revision: revision},
		revision, replayed, err,
	)
}

func (handler *managementHandler) listPricing(response http.ResponseWriter, request *http.Request) {
	pageRequest, err := pricingPageRequest(request)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	principal, err := managementPrincipal(request, domain.CapabilityPricingManage)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	page, err := handlers.ListPricingRevisions(request.Context(), handler.reader, principal, pageRequest)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	next, err := encodePricingCursor(page.Next)
	if err != nil {
		writeError(response, http.StatusInternalServerError, "internal_error")
		return
	}
	items := make([]pricingResponse, len(page.Items))
	for index, item := range page.Items {
		items[index] = pricingDTO(item)
	}
	writeJSON(response, http.StatusOK, listResponse[pricingResponse]{Items: items, NextCursor: next})
}

func (handler *managementHandler) publishPricing(response http.ResponseWriter, request *http.Request) {
	policy := endpointPolicyFromContext(request.Context())
	var input pricingRequest
	if err := managementhttp.DecodeStrictJSON(request, policy.ManagementEndpointSecurityPolicy, &input); err != nil {
		handler.reject(response, request, http.StatusBadRequest, "invalid_request", "content_contract_invalid")
		return
	}
	principal, err := managementPrincipal(request, domain.CapabilityPricingManage)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	record, replayed, err := handlers.PublishPricing(
		request.Context(), handler.writer, handler.clock, principal,
		handlers.PublishPricingCommand{MutationID: strings.TrimSpace(request.Header.Get("Idempotency-Key")), Pricing: domain.PricingSnapshot{
			PricingRevision: input.PricingRevision, Currency: input.Currency,
			InputProviderMicrosPerMillion:      input.InputProviderMicrosPerMillion,
			OutputProviderMicrosPerMillion:     input.OutputProviderMicrosPerMillion,
			CacheReadProviderMicrosPerMillion:  input.CacheReadProviderMicrosPerMillion,
			CacheWriteProviderMicrosPerMillion: input.CacheWriteProviderMicrosPerMillion,
			InputCreditUnitsPerMillion:         input.InputCreditUnitsPerMillion,
			OutputCreditUnitsPerMillion:        input.OutputCreditUnitsPerMillion,
			CacheReadCreditUnitsPerMillion:     input.CacheReadCreditUnitsPerMillion,
			CacheWriteCreditUnitsPerMillion:    input.CacheWriteCreditUnitsPerMillion,
		}},
	)
	handler.writeVersionedMutationResult(
		response, request, http.StatusCreated, pricingDTO(record), record.Revision, replayed, err,
	)
}

func (handler *managementHandler) retirePricing(response http.ResponseWriter, request *http.Request) {
	expectedRevision, err := expectedRevision(request, false)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	principal, err := managementPrincipal(request, domain.CapabilityPricingManage)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	revision, replayed, err := handlers.RetirePricing(
		request.Context(), handler.writer, handler.clock, principal,
		handlers.RetirePricingCommand{
			MutationID:       strings.TrimSpace(request.Header.Get("Idempotency-Key")),
			PricingRevision:  request.PathValue("pricingRevision"),
			ExpectedRevision: expectedRevision,
		},
	)
	handler.writeVersionedMutationResult(
		response, request, http.StatusOK, mutationStatusResponse{Status: "retired", Revision: revision},
		revision, replayed, err,
	)
}

func (handler *managementHandler) listRoutes(response http.ResponseWriter, request *http.Request) {
	pageRequest, err := routePageRequest(request)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	principal, err := managementPrincipal(request, domain.CapabilityRouteManage)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	page, err := handlers.ListRoutes(request.Context(), handler.reader, principal, pageRequest)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	next, err := encodeRouteCursor(page.Next)
	if err != nil {
		writeError(response, http.StatusInternalServerError, "internal_error")
		return
	}
	items := make([]routeResponse, len(page.Items))
	for index, item := range page.Items {
		items[index] = routeDTO(item)
	}
	writeJSON(response, http.StatusOK, listResponse[routeResponse]{Items: items, NextCursor: next})
}

func (handler *managementHandler) publishRoute(response http.ResponseWriter, request *http.Request) {
	expectedRevision, err := expectedRevision(request, true)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	policy := endpointPolicyFromContext(request.Context())
	var input publishRouteRequest
	if err := managementhttp.DecodeStrictJSON(request, policy.ManagementEndpointSecurityPolicy, &input); err != nil {
		handler.reject(response, request, http.StatusBadRequest, "invalid_request", "content_contract_invalid")
		return
	}
	principal, err := managementPrincipal(request, domain.CapabilityRouteManage)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	route, replayed, err := handlers.PublishRoute(
		request.Context(), handler.writer, handler.clock, principal,
		handlers.PublishRouteCommand{
			MutationID: strings.TrimSpace(request.Header.Get("Idempotency-Key")), RouteKey: input.RouteKey,
			RouteRevision: input.RouteRevision, ExpectedRevision: expectedRevision,
			ConnectionKey: input.ConnectionKey, ConnectionRevision: input.ConnectionRevision,
			PricingRevision: input.PricingRevision, Protocol: input.Protocol, UpstreamModel: input.UpstreamModel,
			MaxRequestBytes: input.MaxRequestBytes, MaxOutputTokens: input.MaxOutputTokens,
			MaxRequestsPerMinute:        input.MaxRequestsPerMinute,
			MaxConcurrentInvocations:    input.MaxConcurrentInvocations,
			MaxInvocationDurationMillis: input.MaxInvocationDurationMillis,
		},
	)
	handler.writeVersionedMutationResult(
		response, request, http.StatusCreated, routeDTO(route), route.Revision, replayed, err,
	)
}

func (handler *managementHandler) disableRoute(response http.ResponseWriter, request *http.Request) {
	expectedRevision, err := expectedRevision(request, false)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	policy := endpointPolicyFromContext(request.Context())
	var input disableRouteRequest
	if err := managementhttp.DecodeStrictJSON(request, policy.ManagementEndpointSecurityPolicy, &input); err != nil {
		handler.reject(response, request, http.StatusBadRequest, "invalid_request", "content_contract_invalid")
		return
	}
	principal, err := managementPrincipal(request, domain.CapabilityRouteManage)
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	revision, replayed, err := handlers.DisableRoute(
		request.Context(), handler.writer, handler.clock, principal,
		handlers.DisableRouteCommand{
			MutationID: strings.TrimSpace(request.Header.Get("Idempotency-Key")), RouteKey: request.PathValue("routeKey"),
			DisabledRouteRevision: input.DisabledRouteRevision, ExpectedRevision: expectedRevision,
		},
	)
	handler.writeVersionedMutationResult(
		response, request, http.StatusOK, mutationStatusResponse{Status: "disabled", Revision: revision},
		revision, replayed, err,
	)
}

func managementPrincipal(request *http.Request, capability string) (domain.ManagementPrincipal, error) {
	principal, ok := identitysdk.PrincipalFromContext(request.Context())
	if !ok || !principal.Known || !principal.HasPermission(capability) {
		return domain.ManagementPrincipal{}, domain.ErrForbidden
	}
	value := domain.ManagementPrincipal{
		TenantID: principal.TenantID, SubjectID: principal.UserID,
		AuthorizationRevision: principal.AuthorizationRevision,
		Capabilities:          map[string]struct{}{capability: {}},
	}
	if value.Validate(capability) != nil {
		return domain.ManagementPrincipal{}, domain.ErrForbidden
	}
	return value, nil
}

func catalogPrincipal(request *http.Request) (domain.CatalogPrincipal, error) {
	principal, ok := identitysdk.PrincipalFromContext(request.Context())
	if !ok || !principal.Known || !principal.HasPermission(domain.CapabilityCatalogRead) {
		return domain.CatalogPrincipal{}, domain.ErrForbidden
	}
	value := domain.CatalogPrincipal{
		TenantID: principal.TenantID, SubjectID: principal.UserID,
		AuthorizationRevision: principal.AuthorizationRevision,
		Capabilities:          map[string]struct{}{domain.CapabilityCatalogRead: {}},
	}
	if value.Validate() != nil {
		return domain.CatalogPrincipal{}, domain.ErrForbidden
	}
	return value, nil
}

func connectionPageRequest(request *http.Request) (handlers.ConnectionRevisionPageRequest, error) {
	limit, cursor, err := paginationQuery(request)
	if err != nil {
		return handlers.ConnectionRevisionPageRequest{}, err
	}
	after, err := decodeConnectionCursor(cursor)
	if err != nil {
		return handlers.ConnectionRevisionPageRequest{}, domain.ErrConfigurationInvalid
	}
	return handlers.ConnectionRevisionPageRequest{Limit: limit, After: after}, nil
}

func pricingPageRequest(request *http.Request) (handlers.PricingRevisionPageRequest, error) {
	limit, cursor, err := paginationQuery(request)
	if err != nil {
		return handlers.PricingRevisionPageRequest{}, err
	}
	after, err := decodePricingCursor(cursor)
	if err != nil {
		return handlers.PricingRevisionPageRequest{}, domain.ErrConfigurationInvalid
	}
	return handlers.PricingRevisionPageRequest{Limit: limit, After: after}, nil
}

func routePageRequest(request *http.Request) (handlers.RoutePageRequest, error) {
	limit, cursor, err := paginationQuery(request)
	if err != nil {
		return handlers.RoutePageRequest{}, err
	}
	after, err := decodeRouteCursor(cursor)
	if err != nil {
		return handlers.RoutePageRequest{}, domain.ErrConfigurationInvalid
	}
	return handlers.RoutePageRequest{Limit: limit, After: after}, nil
}

func paginationQuery(request *http.Request) (int, string, error) {
	query := request.URL.Query()
	for key, values := range query {
		if key != "limit" && key != "cursor" || len(values) != 1 {
			return 0, "", domain.ErrConfigurationInvalid
		}
	}
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || parsed == 0 || parsed > handlers.MaximumConfigurationPageSize {
			return 0, "", domain.ErrConfigurationInvalid
		}
		limit = int(parsed)
	}
	return limit, strings.TrimSpace(query.Get("cursor")), nil
}

func expectedRevision(request *http.Request, allowZero bool) (int64, error) {
	values := request.Header.Values("If-Match")
	if len(values) != 1 {
		return 0, domain.ErrConfigurationInvalid
	}
	raw := strings.TrimSpace(values[0])
	if len(raw) < 3 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return 0, domain.ErrConfigurationInvalid
	}
	token := raw[1 : len(raw)-1]
	value, err := strconv.ParseInt(token, 10, 64)
	if err != nil || value < 0 || value == math.MaxInt64 || !allowZero && value == 0 || strconv.FormatInt(value, 10) != token {
		return 0, domain.ErrConfigurationInvalid
	}
	return value, nil
}

func revisionETag(revision int64) string {
	return `"` + strconv.FormatInt(revision, 10) + `"`
}

func (handler *managementHandler) writeVersionedMutationResult(
	response http.ResponseWriter,
	request *http.Request,
	status int,
	value any,
	revision int64,
	replayed bool,
	err error,
) {
	if err != nil {
		handler.writeConfigurationError(response, request, err)
		return
	}
	if revision < 1 {
		handler.writeConfigurationError(response, request, domain.ErrConfigurationUnavailable)
		return
	}
	if replayed {
		response.Header().Set("Idempotency-Replayed", "true")
	}
	response.Header().Set("ETag", revisionETag(revision))
	response.Header().Set("Access-Control-Expose-Headers", "ETag, Idempotency-Replayed")
	writeJSON(response, status, value)
}

func (handler *managementHandler) writeConfigurationError(response http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrForbidden):
		handler.reject(response, request, http.StatusForbidden, "forbidden", "domain_authorization_denied")
	case errors.Is(err, domain.ErrConfigurationInvalid):
		writeError(response, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, domain.ErrConfigurationConflict):
		writeError(response, http.StatusConflict, "conflict")
	case errors.Is(err, domain.ErrConfigurationUnavailable):
		writeError(response, http.StatusServiceUnavailable, "unavailable")
	default:
		writeError(response, http.StatusInternalServerError, "internal_error")
	}
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }

func SystemClock() handlers.Clock { return systemClock{} }
