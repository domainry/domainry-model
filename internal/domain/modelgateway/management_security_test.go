package modelgateway

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestManagementSecurityEventRejectsSensitiveOrAmbiguousShapes(t *testing.T) {
	valid := ManagementSecurityEvent{
		EventID: strings.Repeat("a", 64), Event: ManagementSecurityEventRejected,
		TenantID: "tenant-a", UserID: "user-a", AuthorizationRevision: "revision-a",
		EndpointPolicy: "connection.publish", Method: "POST", Reason: "authorization_denied",
		OriginDigest: strings.Repeat("b", 64), OccurredAt: time.Unix(1, 0).UTC(),
	}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*ManagementSecurityEvent){
		"missing event":       func(value *ManagementSecurityEvent) { value.Event = "" },
		"raw origin":          func(value *ManagementSecurityEvent) { value.OriginDigest = "https://console.example.com" },
		"raw route":           func(value *ManagementSecurityEvent) { value.EndpointPolicy = "/api/model/connection" },
		"unknown method":      func(value *ManagementSecurityEvent) { value.Method = "TRACE" },
		"partial principal":   func(value *ManagementSecurityEvent) { value.UserID = "" },
		"anonymous user":      func(value *ManagementSecurityEvent) { value.TenantID = "" },
		"unbounded reason":    func(value *ManagementSecurityEvent) { value.Reason = "authorization denied" },
		"missing occurred at": func(value *ManagementSecurityEvent) { value.OccurredAt = time.Time{} },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			value := valid
			mutate(&value)
			if value.Validate() == nil {
				t.Fatal("invalid event accepted")
			}
		})
	}
	anonymous := valid
	anonymous.TenantID, anonymous.UserID, anonymous.AuthorizationRevision = "", "", ""
	if err := anonymous.Validate(); err != nil {
		t.Fatalf("anonymous security event rejected: %v", err)
	}
}

func TestManagementSecurityEventHasNoSensitivePayloadFields(t *testing.T) {
	value := reflect.TypeOf(ManagementSecurityEvent{})
	for index := 0; index < value.NumField(); index++ {
		name := strings.ToLower(value.Field(index).Name)
		for _, forbidden := range []string{"token", "credential", "secret", "prompt", "output", "requestbody", "responsebody", "cookie", "authorizationheader"} {
			if strings.Contains(name, forbidden) {
				t.Fatalf("security event exposes forbidden field %q", value.Field(index).Name)
			}
		}
	}
}

func TestValidProviderModelIdentifierRejectsMarkupAndControls(t *testing.T) {
	for _, value := range []string{"gpt-5", "openai/gpt-oss-120b", "publisher:model@2026", "model+variant"} {
		if !ValidProviderModelIdentifier(value) {
			t.Fatalf("valid model %q rejected", value)
		}
	}
	for _, value := range []string{"<script>alert(1)</script>", " model", "model name", "model\nname", strings.Repeat("a", 257)} {
		if ValidProviderModelIdentifier(value) {
			t.Fatalf("unsafe model %q accepted", value)
		}
	}
}
