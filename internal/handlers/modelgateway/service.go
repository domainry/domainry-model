package modelgateway

import (
	"context"
	"errors"
	"mime"
	"strings"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	"github.com/domainry/praxis-llm-gateway/internal/security/netpolicy"
)

type RouteResolver interface {
	Resolve(context.Context, domain.RuntimePrincipal, string, string) (domain.RouteDecision, error)
}

type WorkspaceAuthorizer interface {
	Authorize(context.Context, domain.RuntimePrincipal, string) error
}

type RequestMeter interface {
	Inspect(domain.Protocol, string, []byte) (domain.RequestFacts, error)
	BindModel(domain.Protocol, string, []byte, string, string) ([]byte, error)
}

type UsageAdmitter interface {
	Admit(context.Context, domain.AdmissionRequest) (domain.UsageAdmission, error)
}

type ContextAdmitter interface {
	AdmitContext(context.Context, domain.ContextAdmissionRequest) (domain.ContextAdmission, error)
}

type InvocationLedger interface {
	Begin(context.Context, domain.InvocationAttempt) error
	Complete(context.Context, domain.InvocationCompletion) error
}

type InvocationLimiter interface {
	Acquire(context.Context, domain.InvocationLimitRequest) (domain.InvocationPermit, error)
	Release(context.Context, domain.InvocationPermit) error
}

type SecretBroker interface {
	Use(context.Context, domain.SecretUseRequest) (*domain.SecretValue, error)
}

type ProviderStreamSink interface {
	Open(context.Context, domain.ProviderStreamMetadata) error
	Write(context.Context, []byte) error
}

type ProviderTransport interface {
	Forward(context.Context, domain.ProviderRequest, ProviderStreamSink) (domain.ProviderResult, error)
}

type Clock interface {
	Now() time.Time
}

type InvokeInput struct {
	Principal     domain.RuntimePrincipal
	RequestID     string
	WorkspaceID   string
	RouteKey      string
	RouteRevision string
	Protocol      domain.Protocol
	Method        string
	ProviderPath  string
	RawQuery      string
	Headers       map[string][]string
	Body          []byte
	StreamSink    ProviderStreamSink
}

func Invoke(
	ctx context.Context,
	workspaces WorkspaceAuthorizer,
	routes RouteResolver,
	meter RequestMeter,
	contexts ContextAdmitter,
	usage UsageAdmitter,
	ledger InvocationLedger,
	limiter InvocationLimiter,
	secrets SecretBroker,
	transport ProviderTransport,
	clock Clock,
	input InvokeInput,
) (domain.ProviderResult, error) {
	input = normalizeInput(input)
	if ctx == nil || workspaces == nil || routes == nil || meter == nil || contexts == nil || usage == nil || ledger == nil || limiter == nil || secrets == nil || transport == nil || clock == nil {
		return domain.ProviderResult{}, domain.ErrForbidden
	}
	if err := validateInput(input); err != nil {
		return domain.ProviderResult{}, err
	}
	if err := workspaces.Authorize(ctx, input.Principal, input.WorkspaceID); err != nil {
		return domain.ProviderResult{}, domain.ErrForbidden
	}
	route, err := routes.Resolve(ctx, input.Principal, input.RouteKey, input.RouteRevision)
	if err != nil {
		return domain.ProviderResult{}, err
	}
	if err := validateRoute(input, route); err != nil {
		return domain.ProviderResult{}, err
	}
	facts, err := meter.Inspect(input.Protocol, input.ProviderPath, input.Body)
	if err != nil || facts.Streaming && input.StreamSink == nil || strings.TrimSpace(facts.Model) != route.RouteKey || facts.RequestedTokens <= 0 || facts.RequestedTokens > route.MaxOutputTokens {
		return domain.ProviderResult{}, domain.ErrInvalidRequest
	}
	for _, candidate := range facts.Contexts {
		admission, admitErr := contexts.AdmitContext(ctx, domain.ContextAdmissionRequest{
			TenantID: input.Principal.TenantID, RuntimeID: input.Principal.RuntimeID,
			WorkspaceID: input.WorkspaceID, RequestID: input.RequestID,
			RouteKey: route.RouteKey, RouteRevision: route.RouteRevision, Candidate: candidate,
		})
		if admitErr != nil || admission.Validate(candidate) != nil {
			return domain.ProviderResult{}, domain.ErrContextRejected
		}
	}
	providerBody, err := meter.BindModel(input.Protocol, input.ProviderPath, input.Body, route.RouteKey, route.UpstreamModel)
	if err != nil || len(providerBody) == 0 || int64(len(providerBody)) > route.MaxRequestBytes {
		clear(providerBody)
		return domain.ProviderResult{}, domain.ErrInvalidRequest
	}
	defer clear(providerBody)

	admissionRequest := domain.AdmissionRequest{
		RequestID: input.RequestID, TenantID: input.Principal.TenantID, UserID: input.Principal.UserID,
		RuntimeID: input.Principal.RuntimeID, RouteKey: route.RouteKey, RouteRevision: route.RouteRevision,
		ConnectionKey: route.ConnectionKey, ConnectionRevision: route.ConnectionRevision,
		Protocol: route.Protocol, Provider: route.Provider, ProviderModel: route.UpstreamModel,
		RequestedOutputTokens: facts.RequestedTokens, Pricing: route.Pricing,
	}
	admission, err := usage.Admit(ctx, admissionRequest)
	if err != nil {
		return domain.ProviderResult{}, err
	}
	if admission.Validate(input.RequestID) != nil {
		return domain.ProviderResult{}, domain.ErrForbidden
	}
	attempt := domain.InvocationAttempt{
		RequestID: input.RequestID, TenantID: input.Principal.TenantID, UserID: input.Principal.UserID,
		RuntimeID: input.Principal.RuntimeID, AuthorizationRevision: input.Principal.AuthorizationRevision,
		RouteKey: route.RouteKey, RouteRevision: route.RouteRevision, ConnectionKey: route.ConnectionKey,
		ConnectionRevision: route.ConnectionRevision, PricingRevision: route.Pricing.PricingRevision,
		Protocol: route.Protocol, Provider: route.Provider, Model: route.UpstreamModel, RequestedOutputTokens: facts.RequestedTokens,
		Streaming: facts.Streaming, AdmissionDigest: admission.AdmissionDigest,
	}
	if err := attempt.Validate(); err != nil {
		return domain.ProviderResult{}, err
	}
	if err := ledger.Begin(ctx, attempt); err != nil {
		return domain.ProviderResult{}, err
	}
	limits := domain.InvocationLimits{
		MaxRequestsPerMinute: route.MaxRequestsPerMinute, MaxConcurrentInvocations: route.MaxConcurrentInvocations,
		MaxInvocationDurationMillis: route.MaxInvocationDurationMillis,
	}
	permit, err := limiter.Acquire(ctx, domain.InvocationLimitRequest{
		TenantID: input.Principal.TenantID, RequestID: input.RequestID,
		RouteKey: route.RouteKey, RouteRevision: route.RouteRevision, Limits: limits,
	})
	if err != nil {
		return domain.ProviderResult{}, completeFailure(ctx, ledger, clock, input.Principal.TenantID, input.RequestID, facts.Streaming, invocationLimitErrorClass(err), err)
	}
	defer releaseInvocationPermit(limiter, permit)

	credential, err := secrets.Use(ctx, domain.SecretUseRequest{
		TenantID: input.Principal.TenantID, UserID: input.Principal.UserID,
		RuntimeID: input.Principal.RuntimeID, WorkspaceID: input.WorkspaceID,
		SecretID: route.CredentialSecretID, GrantID: route.CredentialGrantID,
		RouteKey: route.RouteKey, RouteRevision: route.RouteRevision, ConnectionKey: route.ConnectionKey,
		ConnectionRevision: route.ConnectionRevision, Purpose: route.CredentialPurpose,
	})
	if err != nil {
		return domain.ProviderResult{}, completeFailure(ctx, ledger, clock, input.Principal.TenantID, input.RequestID, facts.Streaming, "credential_unavailable", err)
	}
	defer credential.Destroy()

	providerContext, cancelProvider := context.WithTimeout(ctx, time.Duration(route.MaxInvocationDurationMillis)*time.Millisecond)
	defer cancelProvider()
	result, providerErr := transport.Forward(providerContext, domain.ProviderRequest{
		RequestID: input.RequestID, Protocol: route.Protocol, Method: input.Method,
		ProviderPath: input.ProviderPath, RawQuery: input.RawQuery, Headers: cloneHeaders(input.Headers),
		Body: providerBody, Upstream: route.Upstream, UpstreamModel: route.UpstreamModel,
		AuthScheme: route.AuthScheme, AuthHeaderName: route.AuthHeaderName, Credential: credential, Streaming: facts.Streaming,
	}, input.StreamSink)
	credential.Destroy()
	occurredAt := clock.Now().UTC()
	if occurredAt.IsZero() {
		return domain.ProviderResult{}, completeFailure(ctx, ledger, clock, input.Principal.TenantID, input.RequestID, facts.Streaming, "clock_unavailable", domain.ErrSettlementPending)
	}
	completion := domain.InvocationCompletion{
		TenantID: input.Principal.TenantID, RequestID: input.RequestID, ReachedProvider: result.ReachedProvider,
		HTTPStatus: result.HTTPStatus, InputTokens: result.InputTokens,
		OutputTokens: result.OutputTokens, CacheReadTokens: result.CacheReadTokens,
		CacheCreationTokens: result.CacheCreationTokens, UsageSource: result.UsageSource, UsageTrusted: result.UsageTrusted,
		ProviderReference: result.ProviderReference, Outcome: "success", FirstTokenMillis: result.FirstTokenMillis,
		DurationMillis: result.DurationMillis, Streaming: result.Streaming, StreamStarted: result.StreamStarted,
		StreamCompleted: result.StreamCompleted, OccurredAt: occurredAt,
	}
	if providerErr != nil {
		completion.Outcome = "failed"
		completion.ErrorClass = providerErrorClass(providerContext, providerErr)
	} else if !trustedUsage(result) {
		completion.Outcome = "settlement_pending"
		completion.ErrorClass = "usage_untrusted"
		providerErr = domain.ErrSettlementPending
	}
	if err := completion.Validate(); err != nil {
		usageSource := "not_reached"
		if result.ReachedProvider {
			usageSource = "unavailable"
		}
		completion = domain.InvocationCompletion{
			TenantID: input.Principal.TenantID, RequestID: input.RequestID,
			ReachedProvider: result.ReachedProvider, HTTPStatus: result.HTTPStatus,
			UsageSource: usageSource, Outcome: "failed", ErrorClass: "provider_response_invalid",
			ProviderReference: result.ProviderReference, DurationMillis: result.DurationMillis,
			Streaming: result.Streaming, StreamStarted: result.StreamStarted, StreamCompleted: result.StreamCompleted, OccurredAt: occurredAt,
		}
		providerErr = domain.ErrProviderResponse
	}
	if completeErr := completeInvocation(ctx, ledger, completion); completeErr != nil {
		return result, errors.Join(domain.ErrSettlementPending, completeErr, providerErr)
	}
	if providerErr != nil {
		return result, providerErr
	}
	return result, nil
}

func completeFailure(ctx context.Context, ledger InvocationLedger, clock Clock, tenantID, requestID string, streaming bool, class string, cause error) error {
	completionErr := completeInvocation(ctx, ledger, domain.InvocationCompletion{
		TenantID: tenantID, RequestID: requestID, UsageSource: "not_reached", Outcome: "failed", ErrorClass: class,
		Streaming: streaming, OccurredAt: clock.Now().UTC(),
	})
	if completionErr != nil {
		return errors.Join(domain.ErrSettlementPending, completionErr, cause)
	}
	return cause
}

func completeInvocation(ctx context.Context, ledger InvocationLedger, completion domain.InvocationCompletion) error {
	persistContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return ledger.Complete(persistContext, completion)
}

func releaseInvocationPermit(limiter InvocationLimiter, permit domain.InvocationPermit) {
	releaseContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Lease expiry is the enforcement boundary; a failed eager release can only reduce capacity until expiry.
	_ = limiter.Release(releaseContext, permit)
}

func invocationLimitErrorClass(err error) string {
	if errors.Is(err, domain.ErrInvocationRateLimited) {
		return "gateway_rate_limited"
	}
	if errors.Is(err, domain.ErrInvocationConcurrency) {
		return "gateway_concurrency_limited"
	}
	return "gateway_limit_unavailable"
}

func providerErrorClass(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return "provider_canceled"
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return "provider_timeout"
	}
	if errors.Is(err, domain.ErrProviderRejected) {
		return "provider_rejected"
	}
	if errors.Is(err, domain.ErrProviderResponse) {
		return "provider_response_invalid"
	}
	if errors.Is(err, domain.ErrProviderStream) {
		return "provider_stream_interrupted"
	}
	if errors.Is(err, domain.ErrProviderUnavailable) {
		return "provider_unavailable"
	}
	return "provider_failure"
}

func normalizeInput(input InvokeInput) InvokeInput {
	input.RequestID = strings.TrimSpace(input.RequestID)
	input.WorkspaceID = strings.TrimSpace(input.WorkspaceID)
	input.RouteKey = strings.TrimSpace(input.RouteKey)
	input.RouteRevision = strings.TrimSpace(input.RouteRevision)
	input.Method = strings.ToUpper(strings.TrimSpace(input.Method))
	input.ProviderPath = strings.TrimSpace(input.ProviderPath)
	input.RawQuery = strings.TrimSpace(input.RawQuery)
	return input
}

func validateInput(input InvokeInput) error {
	principal := input.Principal
	if principal.ValidateInvoke() != nil {
		return domain.ErrForbidden
	}
	if !safeIdentifier(input.RequestID) || !safeIdentifier(input.WorkspaceID) || !safeIdentifier(input.RouteKey) || !safeIdentifier(input.RouteRevision) || !input.Protocol.Valid() || input.Method != "POST" || !safeProviderPath(input.ProviderPath) || input.RawQuery != "" || len(input.Body) == 0 || int64(len(input.Body)) > domain.MaximumRequestBytes {
		return domain.ErrInvalidRequest
	}
	if expectedPath(input.Protocol) != input.ProviderPath || hasForbiddenHeader(input.Headers) || !validJSONContentType(input.Headers) {
		return domain.ErrInvalidRequest
	}
	return nil
}

func validateRoute(input InvokeInput, route domain.RouteDecision) error {
	if route.Validate() != nil || route.TenantID != input.Principal.TenantID || route.RouteKey != input.RouteKey || route.RouteRevision != input.RouteRevision || route.Protocol != input.Protocol {
		return domain.ErrRouteUnavailable
	}
	if !safeIdentifier(route.Provider) {
		return domain.ErrRouteUnavailable
	}
	if int64(len(input.Body)) > route.MaxRequestBytes || !containsFold(route.AllowedMethods, input.Method) || !allowedPath(route.AllowedPathPrefixes, input.ProviderPath) {
		return domain.ErrRouteUnavailable
	}
	if _, err := netpolicy.ParseHTTPSOrigin(route.Upstream); err != nil {
		return domain.ErrRouteUnavailable
	}
	return nil
}

func expectedPath(protocol domain.Protocol) string {
	return protocol.ProviderPath()
}

func safeProviderPath(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "\\") {
		return false
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func safeIdentifier(value string) bool {
	if value == "" || len(value) > 200 {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '-' || character == '_' || character == '.' {
			continue
		}
		return false
	}
	return true
}

func allowedPath(prefixes []string, path string) bool {
	for _, prefix := range prefixes {
		prefix = strings.TrimRight(strings.TrimSpace(prefix), "/")
		if prefix != "" && (path == prefix || strings.HasPrefix(path, prefix+"/")) {
			return true
		}
	}
	return false
}

func containsFold(values []string, expected string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), expected) {
			return true
		}
	}
	return false
}

func hasForbiddenHeader(headers map[string][]string) bool {
	for name := range headers {
		if forbiddenHeader(name) {
			return true
		}
	}
	return false
}

func validJSONContentType(headers map[string][]string) bool {
	var values []string
	for name, candidates := range headers {
		if strings.EqualFold(strings.TrimSpace(name), "content-type") {
			values = append(values, candidates...)
		}
	}
	if len(values) != 1 {
		return false
	}
	mediaType, parameters, err := mime.ParseMediaType(values[0])
	return err == nil && strings.EqualFold(mediaType, "application/json") && len(parameters) == 0
}

func forbiddenHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "host", "connection", "upgrade", "transfer-encoding", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-api-key", "x-goog-api-key":
		return true
	default:
		return false
	}
}

func cloneHeaders(headers map[string][]string) map[string][]string {
	cloned := make(map[string][]string, len(headers))
	for name, values := range headers {
		cloned[name] = append([]string(nil), values...)
	}
	return cloned
}

func trustedUsage(result domain.ProviderResult) bool {
	return result.UsageTrusted && result.InputTokens >= 0 && result.OutputTokens >= 0 && result.CacheReadTokens >= 0 && result.CacheCreationTokens >= 0
}
