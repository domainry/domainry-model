package modelgateway

import "time"

const (
	ManagementRateLimitScopeTenantUserEndpoint = "tenant_user_endpoint"
	MaximumManagementRateLimitRequests         = 10_000
	MaximumManagementRateLimitWindowSeconds    = 3_600
)

type ManagementRateLimitRequest struct {
	TenantID        string
	UserID          string
	EndpointPolicy  string
	Scope           string
	MaximumRequests int64
	WindowSeconds   int64
}

func (request ManagementRateLimitRequest) Validate() error {
	if !ValidConfigurationIdentifier(request.TenantID) || !ValidConfigurationIdentifier(request.UserID) ||
		!ValidConfigurationIdentifier(request.EndpointPolicy) || request.Scope != ManagementRateLimitScopeTenantUserEndpoint ||
		request.MaximumRequests < 1 || request.MaximumRequests > MaximumManagementRateLimitRequests ||
		request.WindowSeconds < 1 || request.WindowSeconds > MaximumManagementRateLimitWindowSeconds {
		return ErrConfigurationInvalid
	}
	return nil
}

type ManagementRateLimitDecision struct {
	Allowed    bool
	RetryAfter time.Duration
}

func (decision ManagementRateLimitDecision) Validate() error {
	if decision.Allowed {
		if decision.RetryAfter != 0 {
			return ErrConfigurationInvalid
		}
		return nil
	}
	if decision.RetryAfter <= 0 || decision.RetryAfter > time.Hour {
		return ErrConfigurationInvalid
	}
	return nil
}
