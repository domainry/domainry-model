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
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	protocol "github.com/domainry/praxis-protocol/go/v9"
	"github.com/domainry/praxis-protocol/go/v9/managementhttp"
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
	if ctx != nil {
		if policy, ok := ctx.Value(policyContextKey{}).(EndpointPolicy); ok {
			return policy
		}
	}
	return EndpointPolicy{ManagementEndpointSecurityPolicy: protocol.ManagementEndpointSecurityPolicy{ID: "management.unknown"}}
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
			Scope: policy.RateLimitScope, MaximumRequests: int64(policy.RateLimit.MaximumRequests),
			WindowSeconds: int64(policy.RateLimit.WindowSeconds),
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
			Access:   identitysdk.AccessRequest{ObjectKey: policy.ExactPermission.Resource, Action: policy.ExactPermission.Action},
		})
		if err != nil {
			handler.reject(response, request, http.StatusServiceUnavailable, "identity_unavailable", "reauthorization_failed")
			return
		}
		if !decision.Allowed {
			handler.reject(response, request, http.StatusForbidden, "forbidden", "reauthorization_denied")
			return
		}
		if decision.UserID != identity.Principal.UserID || decision.ObjectKey != policy.ExactPermission.Resource ||
			decision.Action != policy.ExactPermission.Action || decision.FieldKey != "" || decision.RecordID != "" ||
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

func writeTransportRejection(response http.ResponseWriter, rejection managementhttp.Rejection) {
	publicCode := "invalid_request"
	switch rejection.Status {
	case http.StatusUnauthorized:
		publicCode = "unauthorized"
	case http.StatusForbidden:
		publicCode = "forbidden"
	case http.StatusNotFound:
		publicCode = "not_found"
	case http.StatusServiceUnavailable:
		publicCode = "unavailable"
	}
	if rejection.Status == http.StatusUnauthorized {
		response.Header().Set("WWW-Authenticate", "Bearer")
	}
	writeError(response, rejection.Status, publicCode)
}

func (handler *managementHandler) observeTransportRejection(event managementhttp.RejectionEvent) {
	random := make([]byte, sha256.Size)
	if _, err := rand.Read(random); err != nil {
		return
	}
	securityEvent := domain.ManagementSecurityEvent{
		EventID: hex.EncodeToString(random), Event: domain.ManagementSecurityEventRejected,
		TenantID: event.Principal.TenantID, UserID: event.Principal.UserID,
		AuthorizationRevision: event.Principal.AuthorizationRevision,
		EndpointPolicy:        event.PolicyID, Method: event.Method, Reason: transportRejectionReason(event.Reason),
		OriginDigest: event.OriginDigest, OccurredAt: handler.clock.Now().UTC(),
	}
	if securityEvent.Validate() != nil {
		return
	}
	auditContext, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := handler.auditor.RecordManagementSecurityEvent(auditContext, securityEvent); err != nil {
		slog.Error("model management security audit failed")
	}
}

func transportRejectionReason(reason string) string {
	switch reason {
	case managementhttp.CodeOriginRequired:
		return "origin_required"
	case managementhttp.CodeOriginForbidden:
		return "cors_denied"
	case managementhttp.CodePreflightInvalid:
		return "preflight_invalid"
	case managementhttp.CodeRouteNotFound:
		return "route_not_found"
	case managementhttp.CodeRequestTargetInvalid:
		return "request_target_invalid"
	case managementhttp.CodeAuthorizationInvalid:
		return "authorization_header_invalid"
	case managementhttp.CodeCSRFInvalid:
		return "csrf_invalid"
	default:
		return "request_shape_invalid"
	}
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
		slog.Error("model management security audit failed")
	}
}

func writeError(response http.ResponseWriter, status int, code string) {
	writeJSON(response, status, map[string]string{"error": code})
}

func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}
