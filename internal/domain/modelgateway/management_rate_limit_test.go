package modelgateway

import (
	"testing"
	"time"
)

func TestManagementRateLimitRequestRequiresExactTenantUserEndpointScope(t *testing.T) {
	valid := ManagementRateLimitRequest{
		TenantID: "tenant-a", UserID: "user-a", EndpointPolicy: "route.publish",
		Scope: ManagementRateLimitScopeTenantUserEndpoint, MaximumRequests: 30, WindowSeconds: 60,
	}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*ManagementRateLimitRequest){
		"tenant":   func(value *ManagementRateLimitRequest) { value.TenantID = "" },
		"user":     func(value *ManagementRateLimitRequest) { value.UserID = "" },
		"endpoint": func(value *ManagementRateLimitRequest) { value.EndpointPolicy = "" },
		"scope":    func(value *ManagementRateLimitRequest) { value.Scope = "tenant" },
		"maximum":  func(value *ManagementRateLimitRequest) { value.MaximumRequests = 0 },
		"window":   func(value *ManagementRateLimitRequest) { value.WindowSeconds = 0 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			mutate(&candidate)
			if candidate.Validate() == nil {
				t.Fatalf("invalid request accepted: %#v", candidate)
			}
		})
	}
}

func TestManagementRateLimitDecisionHasBoundedRetry(t *testing.T) {
	for _, decision := range []ManagementRateLimitDecision{{Allowed: true}, {RetryAfter: time.Second}, {RetryAfter: time.Hour}} {
		if err := decision.Validate(); err != nil {
			t.Fatalf("valid decision %#v rejected: %v", decision, err)
		}
	}
	for _, decision := range []ManagementRateLimitDecision{{Allowed: true, RetryAfter: time.Second}, {}, {RetryAfter: time.Hour + time.Second}} {
		if decision.Validate() == nil {
			t.Fatalf("invalid decision accepted: %#v", decision)
		}
	}
}
