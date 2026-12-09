package modelgateway

import "time"

const ManagementSecurityEventRejected = "model.management.request_rejected"

type ManagementSecurityEvent struct {
	EventID               string
	Event                 string
	TenantID              string
	UserID                string
	AuthorizationRevision string
	EndpointPolicy        string
	Method                string
	Reason                string
	OriginDigest          string
	OccurredAt            time.Time
}

func (event ManagementSecurityEvent) Validate() error {
	if !validHexDigest(event.EventID) || event.Event != ManagementSecurityEventRejected ||
		!ValidConfigurationIdentifier(event.EndpointPolicy) ||
		!ValidConfigurationIdentifier(event.Reason) || !validManagementMethod(event.Method) ||
		event.OriginDigest != "" && !validHexDigest(event.OriginDigest) || event.OccurredAt.IsZero() {
		return ErrConfigurationInvalid
	}
	if event.TenantID == "" {
		if event.UserID != "" || event.AuthorizationRevision != "" {
			return ErrConfigurationInvalid
		}
		return nil
	}
	if !ValidConfigurationIdentifier(event.TenantID) || !ValidConfigurationIdentifier(event.UserID) ||
		!ValidConfigurationIdentifier(event.AuthorizationRevision) {
		return ErrConfigurationInvalid
	}
	return nil
}

func validManagementMethod(value string) bool {
	switch value {
	case "GET", "POST", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}
