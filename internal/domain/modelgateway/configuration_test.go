package modelgateway

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestConfigurationIdentifiersMatchSecretServiceContract(t *testing.T) {
	for _, value := range []string{
		"tenant-a", "service:praxis-llm-gateway", "route.primary", "connection_revision-1", "grant:01J",
	} {
		if !ValidConfigurationIdentifier(value) {
			t.Fatalf("expected identifier %q to be valid", value)
		}
	}
	for _, value := range []string{
		"", "-leading", ".leading", "_leading", ":leading", "contains space", "contains/slash", "租户-a",
	} {
		if ValidConfigurationIdentifier(value) {
			t.Fatalf("expected identifier %q to be invalid", value)
		}
	}
	tooLong := "a"
	for len(tooLong) < 192 {
		tooLong += "b"
	}
	if ValidConfigurationIdentifier(tooLong) {
		t.Fatal("192-byte identifier was accepted")
	}
}

func TestConfigurationRecordsRejectMalformedResourceIdentifiers(t *testing.T) {
	connection := ProviderConnectionRevision{
		TenantID: "tenant-a", ConnectionKey: "provider", ConnectionRevision: "connection-1", Provider: "openai",
		Upstream: "https://api.openai.com", CredentialSecretID: "secret-a", CredentialGrantID: "grant-a",
		CredentialPurpose: "native_model_provider", AuthScheme: "bearer", Status: "active", Revision: 1,
	}
	connection.CredentialGrantID = "../foreign"
	if connection.Validate() == nil {
		t.Fatal("malformed grant identifier was accepted")
	}
	route := RouteDefinition{
		TenantID: "tenant-a", RouteKey: "primary", RouteRevision: "route-1", ConnectionKey: "provider",
		ConnectionRevision: "connection-1", PricingRevision: "pricing-1", Protocol: ProtocolOpenAIResponses,
		UpstreamModel: "gpt-5", MaxRequestBytes: 1024, MaxOutputTokens: 128, MaxRequestsPerMinute: 60,
		MaxConcurrentInvocations: 10, MaxInvocationDurationMillis: 60_000, Status: "published", Revision: 1,
	}
	route.ConnectionRevision = " revision-1"
	if route.Validate() == nil {
		t.Fatal("malformed connection revision was accepted")
	}
}

func TestConfigurationFingerprintHasUnambiguousFieldBoundaries(t *testing.T) {
	if ConfigurationFingerprint("ab", "c") == ConfigurationFingerprint("a", "bc") {
		t.Fatal("configuration fingerprint is ambiguous across field boundaries")
	}
	if ConfigurationFingerprint("operation", "tenant-a") == ConfigurationFingerprint("operation", "tenant-b") {
		t.Fatal("configuration fingerprint is not tenant bound")
	}
}

func TestConfigurationMutationBindsPrincipalOperationAndCommand(t *testing.T) {
	principal := ManagementPrincipal{
		TenantID: "tenant-a", SubjectID: "admin-a", AuthorizationRevision: "authorization-1",
		Capabilities: map[string]struct{}{CapabilityConnectionManage: {}},
	}
	connection := ProviderConnectionRevision{
		TenantID: "tenant-a", ConnectionKey: "provider", ConnectionRevision: "connection-1", Provider: "openai",
		Upstream: "https://api.openai.com", CredentialSecretID: "secret-a", CredentialGrantID: "grant-a",
		CredentialPurpose: "native_model_provider", AuthScheme: "bearer", Status: "active", Revision: 1,
	}
	mutation, err := NewConnectionConfigurationMutation(principal, "mutation-1", connection)
	if err != nil || mutation.Validate("tenant-a", CapabilityConnectionManage, OperationConnectionPublish) != nil ||
		!validHexDigest(mutation.CommandDigest) || !validHexDigest(mutation.AuditEventID()) {
		t.Fatalf("mutation=%#v error=%v", mutation, err)
	}
	changed := connection
	changed.CredentialGrantID = "grant-b"
	if mutation.CommandDigest == ConfigurationMutationFingerprint(principal, ConnectionConfigurationFingerprint(changed)) {
		t.Fatal("credential grant was not bound into command digest")
	}
	otherPrincipal := principal
	otherPrincipal.SubjectID = "admin-b"
	otherMutation, err := NewConnectionConfigurationMutation(otherPrincipal, "mutation-1", connection)
	if err != nil {
		t.Fatal(err)
	}
	if mutation.CommandDigest == otherMutation.CommandDigest {
		t.Fatal("management actor was not bound into command digest")
	}
}

func TestPricingRetirementMutationBindsTenantActorAndRevision(t *testing.T) {
	principal := ManagementPrincipal{
		TenantID: "tenant-a", SubjectID: "admin-a", AuthorizationRevision: "authorization-1",
		Capabilities: map[string]struct{}{CapabilityPricingManage: {}},
	}
	mutation, err := NewPricingRetireMutation(principal, "mutation-1", "pricing-1", 1)
	if err != nil || mutation.Validate("tenant-a", CapabilityPricingManage, OperationPricingRetire) != nil {
		t.Fatalf("mutation=%#v error=%v", mutation, err)
	}
	if mutation.CommandDigest != ConfigurationMutationFingerprint(
		principal, PricingRetireFingerprint("tenant-a", "pricing-1", 1),
	) {
		t.Fatal("pricing retirement mutation is not bound to its command")
	}
	otherVersion, err := NewPricingRetireMutation(principal, "mutation-2", "pricing-1", 2)
	if err != nil || mutation.CommandDigest == otherVersion.CommandDigest {
		t.Fatal("pricing retirement mutation is not bound to the expected resource revision")
	}
	retired := PricingRevisionRecord{
		TenantID: "tenant-a",
		Pricing: PricingSnapshot{
			PricingRevision: "pricing-1", Currency: "USD",
			InputProviderMicrosPerMillion: 1, OutputProviderMicrosPerMillion: 1,
			CacheReadProviderMicrosPerMillion: 1, CacheWriteProviderMicrosPerMillion: 1,
			InputCreditUnitsPerMillion: 1, OutputCreditUnitsPerMillion: 1,
			CacheReadCreditUnitsPerMillion: 1, CacheWriteCreditUnitsPerMillion: 1,
		},
		Status: "retired", Revision: 2,
	}
	if retired.Validate() != nil {
		t.Fatal("retired pricing revision was rejected")
	}
}

func TestModelAuditEventCannotCarrySensitivePayload(t *testing.T) {
	typeOf := reflect.TypeOf(ModelAuditEvent{})
	for index := 0; index < typeOf.NumField(); index++ {
		name := strings.ToLower(typeOf.Field(index).Name)
		for _, forbidden := range []string{"token", "credential", "value", "plaintext", "ciphertext", "prompt", "output", "requestbody", "responsebody"} {
			if strings.Contains(name, forbidden) {
				t.Fatalf("audit field %q can carry sensitive payload", typeOf.Field(index).Name)
			}
		}
	}
	event := ModelAuditEvent{
		EventID: strings.Repeat("a", 64), Event: OperationConnectionPublish, PrincipalType: PrincipalHuman,
		TenantID: "tenant-a", UserID: "admin-a", Audience: GatewayAudience,
		AuthorizationRevision: "authorization-1", ConnectionKey: "provider", ConnectionRevision: "connection-1",
		SecretID: "secret-a", GrantID: "grant-a", Purpose: "native_model_provider",
		Result: "succeeded", OccurredAt: time.Date(2026, time.December, 8, 12, 0, 0, 0, time.UTC),
	}
	if event.Validate() != nil {
		t.Fatal("valid audit event was rejected")
	}
	event.RuntimeID = "runtime-a"
	if event.Validate() == nil {
		t.Fatal("audit event accepted ambiguous human/runtime actor")
	}
}
