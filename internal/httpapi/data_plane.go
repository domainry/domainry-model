package httpapi

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
)

const (
	maximumInvocationBodyBytes = 16 * 1024 * 1024
	maximumIdentityHeaderBytes = 16 * 1024
	streamWriteTimeout         = 30 * time.Second
)

type RuntimeAuthenticationRequest struct {
	AccessToken string
	DPoPProof   string
	Method      string
	TargetURI   string
}

func (RuntimeAuthenticationRequest) String() string {
	return "RuntimeAuthenticationRequest{credentials=[redacted]}"
}

func (RuntimeAuthenticationRequest) GoString() string {
	return "RuntimeAuthenticationRequest{credentials=[redacted]}"
}

type RuntimeAuthenticator interface {
	Authenticate(context.Context, RuntimeAuthenticationRequest) (domain.RuntimePrincipal, error)
}

type InvokeFunction func(context.Context, handlers.InvokeInput) (domain.ProviderResult, error)

type ModelDataPlaneConfig struct {
	CanonicalOrigin string
	Development     bool
	DevelopmentHost string
	Authenticator   RuntimeAuthenticator
	Invoke          InvokeFunction
}

type modelDataPlane struct {
	canonicalOrigin string
	authenticator   RuntimeAuthenticator
	invoke          InvokeFunction
	mux             *http.ServeMux
}

func NewModelDataPlane(config ModelDataPlaneConfig) (http.Handler, error) {
	origin, err := canonicalInvocationOrigin(config.CanonicalOrigin, config.Development, config.DevelopmentHost)
	if err != nil || config.Authenticator == nil || config.Invoke == nil {
		return nil, errors.New("model data plane configuration is invalid")
	}
	handler := &modelDataPlane{
		canonicalOrigin: origin,
		authenticator:   config.Authenticator,
		invoke:          config.Invoke,
		mux:             http.NewServeMux(),
	}
	handler.mux.HandleFunc("POST /api/llm/routes/{routeKey}/v1/responses", handler.handle(domain.ProtocolOpenAIResponses, "/v1/responses"))
	handler.mux.HandleFunc("POST /api/llm/routes/{routeKey}/v1/chat/completions", handler.handle(domain.ProtocolOpenAIChat, "/v1/chat/completions"))
	handler.mux.HandleFunc("POST /api/llm/routes/{routeKey}/v1/messages", handler.handle(domain.ProtocolAnthropic, "/v1/messages"))
	handler.mux.HandleFunc("/", func(response http.ResponseWriter, _ *http.Request) {
		writeError(response, http.StatusNotFound, "not_found")
	})
	return handler, nil
}

func (handler *modelDataPlane) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	response.Header().Set("Referrer-Policy", "no-referrer")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	handler.mux.ServeHTTP(response, request)
}

func (handler *modelDataPlane) handle(protocol domain.Protocol, providerPath string) http.HandlerFunc {
	return func(response http.ResponseWriter, request *http.Request) {
		if request.URL.RawQuery != "" || request.URL.RawPath != "" || len(request.TransferEncoding) != 0 || request.ContentLength < 0 || request.ContentLength > maximumInvocationBodyBytes {
			writeError(response, http.StatusBadRequest, "invalid_request")
			return
		}
		routeKey := request.PathValue("routeKey")
		if !safeHTTPIdentifier(routeKey, 200) {
			writeError(response, http.StatusBadRequest, "invalid_request")
			return
		}
		accessToken, proof, ok := runtimeIdentityHeaders(request.Header)
		if !ok {
			response.Header().Set("WWW-Authenticate", "DPoP")
			writeError(response, http.StatusUnauthorized, "unauthorized")
			return
		}
		request.Header.Del("Authorization")
		request.Header.Del("DPoP")
		principal, err := handler.authenticator.Authenticate(request.Context(), RuntimeAuthenticationRequest{
			AccessToken: accessToken,
			DPoPProof:   proof,
			Method:      request.Method,
			TargetURI:   handler.canonicalOrigin + request.URL.EscapedPath(),
		})
		accessToken = ""
		proof = ""
		if err != nil || principal.Type != domain.PrincipalRuntime || principal.TenantID == "" || principal.UserID == "" || principal.RuntimeID == "" || principal.AuthorizationRevision == "" || !principal.Allows(domain.CapabilityInvoke) {
			response.Header().Set("WWW-Authenticate", "DPoP")
			writeError(response, http.StatusUnauthorized, "unauthorized")
			return
		}
		requestID, ok := exactSafeHeader(request.Header, "X-Praxis-Request-ID", 200)
		if !ok {
			writeError(response, http.StatusBadRequest, "invalid_request")
			return
		}
		routeRevision, ok := exactSafeHeader(request.Header, "X-Praxis-Route-Revision", 200)
		if !ok {
			writeError(response, http.StatusBadRequest, "invalid_request")
			return
		}
		workspaceID, ok := exactSafeHeader(request.Header, "X-Praxis-Workspace-ID", 200)
		if !ok {
			writeError(response, http.StatusBadRequest, "invalid_request")
			return
		}
		body, err := readInvocationBody(request.Body)
		if err != nil {
			writeError(response, http.StatusBadRequest, "invalid_request")
			return
		}
		sink := &httpProviderStreamSink{response: response}
		result, err := handler.invoke(request.Context(), handlers.InvokeInput{
			Principal: principal, RequestID: requestID, WorkspaceID: workspaceID, RouteKey: routeKey, RouteRevision: routeRevision,
			Protocol: protocol, Method: request.Method, ProviderPath: providerPath,
			RawQuery: request.URL.RawQuery, Headers: providerRequestHeaders(request.Header), Body: body,
			StreamSink: sink,
		})
		clear(body)
		defer clear(result.Body)
		if sink.opened {
			return
		}
		if err != nil {
			writeInvocationError(response, err)
			return
		}
		if result.Streaming || result.HTTPStatus < http.StatusOK || result.HTTPStatus >= http.StatusMultipleChoices || len(result.Body) == 0 {
			writeError(response, http.StatusBadGateway, "provider_response_invalid")
			return
		}
		response.Header().Set("Content-Type", "application/json")
		response.Header().Set("X-Praxis-Request-ID", requestID)
		response.WriteHeader(result.HTTPStatus)
		_, _ = response.Write(result.Body)
	}
}

func canonicalInvocationOrigin(value string, development bool, developmentHost string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed == nil {
		return "", errors.New("canonical model origin is invalid")
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	configuredDevelopmentHost := normalizeDataPlaneDevelopmentHost(developmentHost)
	if !validDataPlaneOriginHost(host) || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.RawPath != "" || parsed.Path != "" && parsed.Path != "/" ||
		developmentHost != "" && configuredDevelopmentHost == "" || !development && configuredDevelopmentHost != "" {
		return "", errors.New("canonical model origin is invalid")
	}
	loopback := host == "localhost" || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
	canonicalHost := host
	if strings.Contains(host, ":") {
		canonicalHost = "[" + host + "]"
	}
	if parsed.Scheme == "https" {
		if loopback && !development || parsed.Port() != "" && parsed.Port() != "443" {
			return "", errors.New("canonical model origin is invalid")
		}
		return "https://" + canonicalHost, nil
	}
	if !development || parsed.Scheme != "http" || !loopback && host != configuredDevelopmentHost {
		return "", errors.New("canonical model origin is invalid")
	}
	port := parsed.Port()
	if port == "" || port == "80" {
		return "", errors.New("canonical model origin is invalid")
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return "", errors.New("canonical model origin is invalid")
	}
	return "http://" + net.JoinHostPort(host, port), nil
}

func normalizeDataPlaneDevelopmentHost(raw string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil || host == "localhost" {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, character := range label {
			if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' {
				continue
			}
			return ""
		}
	}
	return host
}

func validDataPlaneOriginHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if address := net.ParseIP(host); address != nil {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func runtimeIdentityHeaders(headers http.Header) (string, string, bool) {
	authorization, ok := exactHeader(headers, "Authorization")
	if !ok || len(authorization) > maximumIdentityHeaderBytes || !strings.HasPrefix(authorization, "DPoP ") {
		return "", "", false
	}
	accessToken := strings.TrimPrefix(authorization, "DPoP ")
	proof, ok := exactHeader(headers, "DPoP")
	if !ok || !compactToken(accessToken) || !compactToken(proof) {
		return "", "", false
	}
	return accessToken, proof, true
}

func compactToken(value string) bool {
	if value == "" || len(value) > maximumIdentityHeaderBytes || strings.Count(value, ".") != 2 {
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

func exactHeader(headers http.Header, name string) (string, bool) {
	values := headers.Values(name)
	if len(values) != 1 || values[0] == "" || strings.TrimSpace(values[0]) != values[0] || strings.ContainsAny(values[0], "\r\n") {
		return "", false
	}
	return values[0], true
}

func exactSafeHeader(headers http.Header, name string, maximum int) (string, bool) {
	value, ok := exactHeader(headers, name)
	if !ok || len(value) > maximum {
		return "", false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '-' || character == '_' || character == '.' {
			continue
		}
		return "", false
	}
	return value, true
}

func safeHTTPIdentifier(value string, maximum int) bool {
	if value == "" || len(value) > maximum {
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

func readInvocationBody(body io.ReadCloser) ([]byte, error) {
	if body == nil {
		return nil, errors.New("invocation body is required")
	}
	defer body.Close()
	value, err := io.ReadAll(io.LimitReader(body, maximumInvocationBodyBytes+1))
	if err != nil || len(value) == 0 || len(value) > maximumInvocationBodyBytes {
		clear(value)
		return nil, errors.New("invocation body is invalid")
	}
	return value, nil
}

func providerRequestHeaders(headers http.Header) map[string][]string {
	result := make(map[string][]string, len(headers))
	for name, values := range headers {
		if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "DPoP") || strings.EqualFold(name, "X-Praxis-Request-ID") || strings.EqualFold(name, "X-Praxis-Route-Revision") || strings.EqualFold(name, "X-Praxis-Workspace-ID") {
			continue
		}
		result[name] = append([]string(nil), values...)
	}
	return result
}

type httpProviderStreamSink struct {
	response http.ResponseWriter
	opened   bool
}

func (sink *httpProviderStreamSink) Open(_ context.Context, metadata domain.ProviderStreamMetadata) error {
	if sink == nil || sink.response == nil || sink.opened || metadata.HTTPStatus < http.StatusOK || metadata.HTTPStatus >= http.StatusMultipleChoices {
		return domain.ErrProviderStream
	}
	sink.response.Header().Set("Content-Type", "text/event-stream")
	sink.response.Header().Set("X-Accel-Buffering", "no")
	sink.response.WriteHeader(metadata.HTTPStatus)
	sink.opened = true
	return nil
}

func (sink *httpProviderStreamSink) Write(_ context.Context, chunk []byte) error {
	if sink == nil || sink.response == nil || !sink.opened || len(chunk) == 0 {
		return domain.ErrProviderStream
	}
	controller := http.NewResponseController(sink.response)
	if err := controller.SetWriteDeadline(time.Now().Add(streamWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return domain.ErrProviderStream
	}
	if _, err := sink.response.Write(chunk); err != nil {
		return domain.ErrProviderStream
	}
	if err := controller.Flush(); err != nil {
		return domain.ErrProviderStream
	}
	return nil
}

func writeInvocationError(response http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidRequest):
		writeError(response, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, domain.ErrForbidden):
		writeError(response, http.StatusForbidden, "forbidden")
	case errors.Is(err, domain.ErrContextRejected):
		writeError(response, http.StatusForbidden, "context_rejected")
	case errors.Is(err, domain.ErrRouteUnavailable):
		writeError(response, http.StatusNotFound, "route_unavailable")
	case errors.Is(err, domain.ErrInvocationConflict), errors.Is(err, domain.ErrInvocationInProgress), errors.Is(err, domain.ErrInvocationCompleted):
		writeError(response, http.StatusConflict, "request_conflict")
	case errors.Is(err, domain.ErrInvocationRateLimited), errors.Is(err, domain.ErrInvocationConcurrency):
		response.Header().Set("Retry-After", "1")
		writeError(response, http.StatusTooManyRequests, "rate_limited")
	case errors.Is(err, domain.ErrProviderRejected):
		writeError(response, http.StatusBadGateway, "provider_rejected")
	case errors.Is(err, domain.ErrProviderResponse), errors.Is(err, domain.ErrProviderStream):
		writeError(response, http.StatusBadGateway, "provider_response_invalid")
	case errors.Is(err, domain.ErrSettlementPending):
		writeError(response, http.StatusServiceUnavailable, "settlement_pending")
	default:
		writeError(response, http.StatusServiceUnavailable, "gateway_unavailable")
	}
}
