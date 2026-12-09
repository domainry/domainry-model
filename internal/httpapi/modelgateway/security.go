package modelgateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	identityhttp "github.com/domainry/domainry-identity-sdk/httpmiddleware"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

type policyContextKey struct{}

func ParseAllowedOrigins(raw string, development bool) ([]string, error) {
	values := strings.Split(raw, ",")
	seen := map[string]struct{}{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		canonical, err := canonicalOrigin(value, development)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[canonical]; duplicate {
			continue
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	if len(result) == 0 {
		return nil, errors.New("at least one management origin is required")
	}
	sort.Strings(result)
	return result, nil
}

func canonicalOrigin(raw string, development bool) (string, error) {
	if raw == "null" {
		return "", errors.New("null management origin is forbidden")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.RawPath != "" || parsed.Path != "" {
		return "", errors.New("management origin is invalid")
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return "", errors.New("management origin host is invalid")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" {
		if !development || scheme != "http" || host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return "", errors.New("management origin must use HTTPS")
		}
	}
	port := parsed.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	hostPort := host
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	defaultPort := scheme == "https" && port == "443" || scheme == "http" && port == "80"
	if !defaultPort {
		hostPort += ":" + port
	}
	return scheme + "://" + hostPort, nil
}

func (handler *managementHandler) withPolicy(policy EndpointPolicy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		context := context.WithValue(request.Context(), policyContextKey{}, policy)
		next.ServeHTTP(response, request.WithContext(context))
	})
}

func endpointPolicyFromContext(ctx context.Context) EndpointPolicy {
	if ctx == nil {
		return EndpointPolicy{ID: "management.unknown", Method: http.MethodGet}
	}
	if policy, ok := ctx.Value(policyContextKey{}).(EndpointPolicy); ok {
		return policy
	}
	return EndpointPolicy{ID: "management.unknown", Method: http.MethodGet}
}

func (handler *managementHandler) enforceCORS(policy EndpointPolicy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		origins := request.Header.Values("Origin")
		if len(origins) == 0 {
			if policy.Write {
				handler.reject(response, request, http.StatusForbidden, "forbidden", "origin_required")
				return
			}
			next.ServeHTTP(response, request)
			return
		}
		if len(origins) != 1 {
			handler.reject(response, request, http.StatusForbidden, "forbidden", "origin_ambiguous")
			return
		}
		origin, err := canonicalOrigin(strings.TrimSpace(origins[0]), handler.development)
		if err != nil || !handler.allowedOrigins[origin] {
			handler.reject(response, request, http.StatusForbidden, "forbidden", "cors_denied")
			return
		}
		response.Header().Set("Access-Control-Allow-Origin", origin)
		appendVary(response.Header(), "Origin")
		next.ServeHTTP(response, request)
	})
}

func (handler *managementHandler) preflight(response http.ResponseWriter, request *http.Request) bool {
	if request.Method != http.MethodOptions {
		return false
	}
	policy := EndpointPolicy{ID: "management.preflight", Method: http.MethodOptions}
	request = request.WithContext(context.WithValue(request.Context(), policyContextKey{}, policy))
	origins := request.Header.Values("Origin")
	methods := request.Header.Values("Access-Control-Request-Method")
	if len(origins) != 1 || len(methods) != 1 {
		handler.reject(response, request, http.StatusForbidden, "forbidden", "preflight_invalid")
		return true
	}
	origin, err := canonicalOrigin(strings.TrimSpace(origins[0]), handler.development)
	method := strings.ToUpper(strings.TrimSpace(methods[0]))
	if err != nil || !handler.allowedOrigins[origin] || method != http.MethodGet && method != http.MethodPost {
		handler.reject(response, request, http.StatusForbidden, "forbidden", "cors_denied")
		return true
	}
	probe := request.Clone(request.Context())
	probe.Method = method
	_, pattern := handler.mux.Handler(probe)
	if pattern == "" {
		handler.reject(response, request, http.StatusForbidden, "forbidden", "preflight_route_denied")
		return true
	}
	requestedHeaders, ok := parsePreflightHeaders(request.Header.Values("Access-Control-Request-Headers"))
	if !ok {
		handler.reject(response, request, http.StatusForbidden, "forbidden", "preflight_headers_denied")
		return true
	}
	response.Header().Set("Access-Control-Allow-Origin", origin)
	response.Header().Set("Access-Control-Allow-Methods", method)
	if len(requestedHeaders) != 0 {
		response.Header().Set("Access-Control-Allow-Headers", strings.Join(requestedHeaders, ", "))
	}
	response.Header().Set("Access-Control-Max-Age", "600")
	appendVary(response.Header(), "Origin")
	appendVary(response.Header(), "Access-Control-Request-Method")
	appendVary(response.Header(), "Access-Control-Request-Headers")
	response.WriteHeader(http.StatusNoContent)
	return true
}

func parsePreflightHeaders(values []string) ([]string, bool) {
	allowed := map[string]string{
		"authorization": "Authorization", "content-type": "Content-Type", "idempotency-key": "Idempotency-Key",
	}
	seen := map[string]struct{}{}
	result := make([]string, 0, 3)
	for _, value := range values {
		for _, entry := range strings.Split(value, ",") {
			entry = strings.ToLower(strings.TrimSpace(entry))
			canonical, ok := allowed[entry]
			if !ok || entry == "" {
				return nil, false
			}
			if _, duplicate := seen[entry]; duplicate {
				continue
			}
			seen[entry] = struct{}{}
			result = append(result, canonical)
		}
	}
	sort.Strings(result)
	return result, true
}

func (handler *managementHandler) enforceRequestShape(policy EndpointPolicy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != policy.Method {
			handler.reject(response, request, http.StatusMethodNotAllowed, "invalid_request", "method_forbidden")
			return
		}
		if !uniqueBearerAuthorization(request) {
			handler.reject(response, request, http.StatusUnauthorized, "unauthorized", "authorization_header_invalid")
			return
		}
		for _, header := range []string{
			"X-Tenant-ID", "X-Domainry-Tenant-ID", "X-Praxis-Tenant-ID", "X-User-ID",
			"X-Domainry-User-ID", "X-Principal-ID", "X-Authorization-Revision", "DPoP",
		} {
			if len(request.Header.Values(header)) != 0 {
				handler.reject(response, request, http.StatusBadRequest, "invalid_request", "identity_header_forbidden")
				return
			}
		}
		if policy.IdempotencyRequired {
			values := request.Header.Values("Idempotency-Key")
			if len(values) != 1 || !domain.ValidConfigurationIdentifier(strings.TrimSpace(values[0])) {
				handler.reject(response, request, http.StatusBadRequest, "invalid_request", "idempotency_key_invalid")
				return
			}
		} else if len(request.Header.Values("Idempotency-Key")) != 0 {
			handler.reject(response, request, http.StatusBadRequest, "invalid_request", "idempotency_key_forbidden")
			return
		}
		contentTypes := request.Header.Values("Content-Type")
		if policy.JSONBody {
			if len(contentTypes) != 1 || strings.ToLower(strings.TrimSpace(contentTypes[0])) != "application/json" ||
				len(request.Header.Values("Content-Encoding")) != 0 || request.ContentLength > policy.BodyLimit {
				handler.reject(response, request, http.StatusBadRequest, "invalid_request", "content_contract_invalid")
				return
			}
		} else if len(contentTypes) != 0 || len(request.Header.Values("Content-Encoding")) != 0 || request.ContentLength > 0 || len(request.TransferEncoding) != 0 {
			handler.reject(response, request, http.StatusBadRequest, "invalid_request", "body_forbidden")
			return
		}
		next.ServeHTTP(response, request)
	})
}

func uniqueBearerAuthorization(request *http.Request) bool {
	values := request.Header.Values("Authorization")
	if len(values) != 1 || strings.Contains(values[0], ",") {
		return false
	}
	_, ok := identityhttp.BearerToken(request)
	return ok
}

func (handler *managementHandler) requirePasswordChanged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		principal, ok := identitysdk.PrincipalFromContext(request.Context())
		if !ok || !principal.Known {
			handler.reject(response, request, http.StatusUnauthorized, "unauthorized", "principal_missing")
			return
		}
		if principal.MustChangePassword {
			handler.reject(response, request, http.StatusForbidden, "password_change_required", "password_change_required")
			return
		}
		next.ServeHTTP(response, request)
	})
}

func (handler *managementHandler) requireCapability(policy EndpointPolicy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		principal, ok := identitysdk.PrincipalFromContext(request.Context())
		if !ok || !principal.HasPermission(policy.Capability) {
			handler.reject(response, request, http.StatusForbidden, "forbidden", "authorization_denied")
			return
		}
		next.ServeHTTP(response, request)
	})
}

func (handler *managementHandler) enforceRateLimit(policy EndpointPolicy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		principal, ok := identitysdk.PrincipalFromContext(request.Context())
		if !ok || handler.rateLimiter == nil {
			handler.reject(response, request, http.StatusServiceUnavailable, "rate_limit_unavailable", "rate_limit_principal_missing")
			return
		}
		decision, err := handler.rateLimiter.AllowManagementRequest(request.Context(), domain.ManagementRateLimitRequest{
			TenantID: principal.TenantID, UserID: principal.UserID, EndpointPolicy: policy.ID,
			Scope: policy.RateLimitScope, MaximumRequests: policy.RateLimitRequests, WindowSeconds: policy.RateLimitWindowSeconds,
		})
		if err != nil || decision.Validate() != nil {
			handler.reject(response, request, http.StatusServiceUnavailable, "rate_limit_unavailable", "rate_limit_unavailable")
			return
		}
		if !decision.Allowed {
			retryAfter := int64(decision.RetryAfter / time.Second)
			if decision.RetryAfter%time.Second != 0 {
				retryAfter++
			}
			response.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
			handler.reject(response, request, http.StatusTooManyRequests, "rate_limited", "rate_limited")
			return
		}
		next.ServeHTTP(response, request)
	})
}

func (handler *managementHandler) requireReauthorization(policy EndpointPolicy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		identity, ok := identitysdk.RequestIdentityFromContext(request.Context())
		if !ok || handler.authorization == nil {
			handler.reject(response, request, http.StatusServiceUnavailable, "identity_unavailable", "reauthorization_unavailable")
			return
		}
		decision, err := handler.authorization.Reauthorize(request.Context(), identitysdk.DecisionRequest{
			Identity: identity,
			Access:   identitysdk.AccessRequest{ObjectKey: policy.AccessObject, Action: policy.AccessAction},
		})
		if err != nil {
			handler.reject(response, request, http.StatusServiceUnavailable, "identity_unavailable", "reauthorization_failed")
			return
		}
		if !decision.Allowed {
			handler.reject(response, request, http.StatusForbidden, "forbidden", "reauthorization_denied")
			return
		}
		if decision.UserID != identity.Principal.UserID || decision.ObjectKey != policy.AccessObject ||
			decision.Action != policy.AccessAction || decision.FieldKey != "" || decision.RecordID != "" ||
			decision.AuthorizationRevision != identity.Principal.AuthorizationRevision {
			handler.reject(response, request, http.StatusServiceUnavailable, "identity_unavailable", "reauthorization_invalid")
			return
		}
		next.ServeHTTP(response, request)
	})
}

func (handler *managementHandler) identityError(response http.ResponseWriter, request *http.Request, status int, code string) {
	publicCode, reason := "unauthorized", "authentication_failed"
	if status == http.StatusForbidden {
		publicCode, reason = "forbidden", "authentication_forbidden"
	}
	if status >= http.StatusInternalServerError {
		status, publicCode, reason = http.StatusServiceUnavailable, "identity_unavailable", "authentication_unavailable"
	}
	if code == "auth.password_change_required" {
		status, publicCode, reason = http.StatusForbidden, "password_change_required", "password_change_required"
	}
	handler.reject(response, request, status, publicCode, reason)
}

func (handler *managementHandler) reject(response http.ResponseWriter, request *http.Request, status int, publicCode, reason string) {
	if status == http.StatusUnauthorized {
		response.Header().Set("WWW-Authenticate", "Bearer")
	}
	handler.recordRejection(request, reason)
	writeError(response, status, publicCode)
}

func (handler *managementHandler) recordRejection(request *http.Request, reason string) {
	if handler.auditor == nil || request == nil || handler.clock == nil || !domain.ValidConfigurationIdentifier(reason) {
		return
	}
	random := make([]byte, sha256.Size)
	if _, err := rand.Read(random); err != nil {
		return
	}
	policy := endpointPolicyFromContext(request.Context())
	event := domain.ManagementSecurityEvent{
		EventID: hex.EncodeToString(random), Event: domain.ManagementSecurityEventRejected,
		EndpointPolicy: policy.ID, Method: request.Method, Reason: reason, OccurredAt: handler.clock.Now().UTC(),
	}
	if origin := strings.TrimSpace(request.Header.Get("Origin")); origin != "" {
		digest := sha256.Sum256([]byte(origin))
		event.OriginDigest = hex.EncodeToString(digest[:])
	}
	if principal, ok := identitysdk.PrincipalFromContext(request.Context()); ok {
		event.TenantID, event.UserID = principal.TenantID, principal.UserID
		event.AuthorizationRevision = principal.AuthorizationRevision
	}
	if event.Validate() != nil {
		return
	}
	auditContext, cancel := context.WithTimeout(context.WithoutCancel(request.Context()), 500*time.Millisecond)
	defer cancel()
	if err := handler.auditor.RecordManagementSecurityEvent(auditContext, event); err != nil {
		slog.Error("model management security audit failed", "error", err)
	}
}

func setSecurityHeaders(response http.ResponseWriter) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	response.Header().Set("Referrer-Policy", "no-referrer")
	response.Header().Set("X-Content-Type-Options", "nosniff")
}

func appendVary(header http.Header, value string) {
	for _, existing := range header.Values("Vary") {
		for _, entry := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(entry), value) {
				return
			}
		}
	}
	header.Add("Vary", value)
}

func writeError(response http.ResponseWriter, status int, code string) {
	writeJSON(response, status, map[string]string{"error": code})
}

func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}
