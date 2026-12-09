package modelgateway

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	CapabilityConnectionManage = "model.connection.manage"
	CapabilityCatalogRead      = "model.catalog.read"
	CapabilityPricingManage    = "model.pricing.manage"
	CapabilityRouteManage      = "model.route.manage"
)

const (
	OperationConnectionPublish = "model.connection.publish"
	OperationConnectionRevoke  = "model.connection.revoke"
	OperationPricingPublish    = "model.pricing.publish"
	OperationPricingRetire     = "model.pricing.retire"
	OperationRoutePublish      = "model.route.publish"
	OperationRouteDisable      = "model.route.disable"
	GatewayAudience            = "praxis-llm-gateway"
)

var (
	ErrConfigurationInvalid     = errors.New("model configuration is invalid")
	ErrConfigurationConflict    = errors.New("model configuration conflicts with existing state")
	ErrConfigurationUnavailable = errors.New("model configuration is unavailable")
)

type ManagementPrincipal struct {
	TenantID              string
	SubjectID             string
	AuthorizationRevision string
	Capabilities          map[string]struct{}
}

type CatalogPrincipal struct {
	TenantID              string
	SubjectID             string
	AuthorizationRevision string
	Capabilities          map[string]struct{}
}

func (principal CatalogPrincipal) Validate() error {
	if !ValidConfigurationIdentifier(principal.TenantID) ||
		!ValidConfigurationIdentifier(principal.SubjectID) ||
		!ValidConfigurationIdentifier(principal.AuthorizationRevision) {
		return ErrForbidden
	}
	if _, allowed := principal.Capabilities[CapabilityCatalogRead]; !allowed {
		return ErrForbidden
	}
	return nil
}

type ConfigurationMutation struct {
	MutationID    string
	Operation     string
	CommandDigest string
	Principal     ManagementPrincipal
}

func newConfigurationMutation(
	principal ManagementPrincipal,
	capability, operation, mutationID, resourceDigest string,
) (ConfigurationMutation, error) {
	mutationID = strings.TrimSpace(mutationID)
	if principal.Validate(capability) != nil || !ValidConfigurationIdentifier(mutationID) ||
		!ValidConfigurationIdentifier(operation) || !validHexDigest(resourceDigest) {
		return ConfigurationMutation{}, ErrForbidden
	}
	return ConfigurationMutation{
		MutationID: mutationID, Operation: operation,
		CommandDigest: ConfigurationMutationFingerprint(principal, resourceDigest),
		Principal:     principal,
	}, nil
}

func NewConnectionConfigurationMutation(
	principal ManagementPrincipal,
	mutationID string,
	connection ProviderConnectionRevision,
) (ConfigurationMutation, error) {
	return newConfigurationMutation(
		principal, CapabilityConnectionManage, OperationConnectionPublish, mutationID,
		ConnectionConfigurationFingerprint(connection),
	)
}

func NewPricingConfigurationMutation(
	principal ManagementPrincipal,
	mutationID string,
	pricing PricingRevisionRecord,
) (ConfigurationMutation, error) {
	return newConfigurationMutation(
		principal, CapabilityPricingManage, OperationPricingPublish, mutationID,
		PricingConfigurationFingerprint(pricing),
	)
}

func NewPricingRetireMutation(
	principal ManagementPrincipal,
	mutationID, pricingRevision string,
) (ConfigurationMutation, error) {
	return newConfigurationMutation(
		principal, CapabilityPricingManage, OperationPricingRetire, mutationID,
		PricingRetireFingerprint(principal.TenantID, pricingRevision),
	)
}

func NewConnectionRevokeMutation(
	principal ManagementPrincipal,
	mutationID, connectionKey, connectionRevision string,
) (ConfigurationMutation, error) {
	return newConfigurationMutation(
		principal, CapabilityConnectionManage, OperationConnectionRevoke, mutationID,
		ConnectionRevokeFingerprint(principal.TenantID, connectionKey, connectionRevision),
	)
}

func NewRouteConfigurationMutation(
	principal ManagementPrincipal,
	mutationID string,
	route RouteDefinition,
	expectedRevision string,
) (ConfigurationMutation, error) {
	return newConfigurationMutation(
		principal, CapabilityRouteManage, OperationRoutePublish, mutationID,
		RouteConfigurationFingerprint(route, expectedRevision),
	)
}

func NewRouteDisableMutation(
	principal ManagementPrincipal,
	mutationID, routeKey, expectedRevision, disabledRevision string,
) (ConfigurationMutation, error) {
	return newConfigurationMutation(
		principal, CapabilityRouteManage, OperationRouteDisable, mutationID,
		RouteDisableFingerprint(principal.TenantID, routeKey, expectedRevision, disabledRevision),
	)
}

func (mutation ConfigurationMutation) Validate(tenantID, capability, operation string) error {
	if mutation.Principal.Validate(capability) != nil || mutation.Principal.TenantID != tenantID ||
		mutation.Operation != operation || !ValidConfigurationIdentifier(mutation.MutationID) ||
		!validHexDigest(mutation.CommandDigest) {
		return ErrForbidden
	}
	return nil
}

func (mutation ConfigurationMutation) AuditEventID() string {
	if mutation.MutationID == "" || mutation.Operation == "" || mutation.Principal.TenantID == "" {
		return ""
	}
	return ConfigurationFingerprint("audit", mutation.Principal.TenantID, mutation.Operation, mutation.MutationID)
}

func ConfigurationFingerprint(fields ...string) string {
	digest := sha256.New()
	var size [8]byte
	for _, field := range fields {
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		_, _ = digest.Write(size[:])
		_, _ = digest.Write([]byte(field))
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func ConfigurationMutationFingerprint(principal ManagementPrincipal, resourceDigest string) string {
	return ConfigurationFingerprint(
		"mutation", principal.TenantID, principal.SubjectID, principal.AuthorizationRevision, resourceDigest,
	)
}

func ConnectionConfigurationFingerprint(connection ProviderConnectionRevision) string {
	return ConfigurationFingerprint(
		OperationConnectionPublish, connection.TenantID, connection.ConnectionKey,
		connection.ConnectionRevision, connection.Provider, connection.Upstream,
		connection.CredentialSecretID, connection.CredentialGrantID, connection.CredentialPurpose,
		connection.AuthScheme, connection.AuthHeaderName, connection.Status,
	)
}

func PricingConfigurationFingerprint(pricing PricingRevisionRecord) string {
	value := pricing.Pricing
	return ConfigurationFingerprint(
		OperationPricingPublish, pricing.TenantID, value.PricingRevision, value.Currency,
		strconv.FormatInt(value.InputProviderMicrosPerMillion, 10),
		strconv.FormatInt(value.OutputProviderMicrosPerMillion, 10),
		strconv.FormatInt(value.CacheReadProviderMicrosPerMillion, 10),
		strconv.FormatInt(value.CacheWriteProviderMicrosPerMillion, 10),
		strconv.FormatInt(value.InputCreditUnitsPerMillion, 10),
		strconv.FormatInt(value.OutputCreditUnitsPerMillion, 10),
		strconv.FormatInt(value.CacheReadCreditUnitsPerMillion, 10),
		strconv.FormatInt(value.CacheWriteCreditUnitsPerMillion, 10), pricing.Status,
	)
}

func ConnectionRevokeFingerprint(tenantID, connectionKey, connectionRevision string) string {
	return ConfigurationFingerprint(
		OperationConnectionRevoke, tenantID, connectionKey, connectionRevision,
	)
}

func PricingRetireFingerprint(tenantID, pricingRevision string) string {
	return ConfigurationFingerprint(OperationPricingRetire, tenantID, pricingRevision)
}

func RouteConfigurationFingerprint(route RouteDefinition, expectedRevision string) string {
	return ConfigurationFingerprint(
		OperationRoutePublish, route.TenantID, route.RouteKey, route.RouteRevision, expectedRevision,
		route.ConnectionKey, route.ConnectionRevision, route.PricingRevision, string(route.Protocol),
		route.UpstreamModel, strconv.FormatInt(route.MaxRequestBytes, 10),
		strconv.FormatInt(route.MaxOutputTokens, 10), strconv.FormatInt(route.MaxRequestsPerMinute, 10),
		strconv.FormatInt(route.MaxConcurrentInvocations, 10),
		strconv.FormatInt(route.MaxInvocationDurationMillis, 10), route.Status,
	)
}

func RouteDisableFingerprint(tenantID, routeKey, expectedRevision, disabledRevision string) string {
	return ConfigurationFingerprint(
		OperationRouteDisable, tenantID, routeKey, expectedRevision, disabledRevision,
	)
}

type ModelAuditEvent struct {
	EventID               string
	Event                 string
	PrincipalType         PrincipalType
	TenantID              string
	UserID                string
	RuntimeID             string
	ApplicationKey        string
	Audience              string
	AuthorizationRevision string
	RouteKey              string
	RouteRevision         string
	ConnectionKey         string
	ConnectionRevision    string
	PricingRevision       string
	SecretID              string
	GrantID               string
	Purpose               string
	Result                string
	OccurredAt            time.Time
}

func (event ModelAuditEvent) Validate() error {
	if !validHexDigest(event.EventID) || !ValidConfigurationIdentifier(event.Event) ||
		!ValidConfigurationIdentifier(event.TenantID) || event.Audience != GatewayAudience ||
		!ValidConfigurationIdentifier(event.AuthorizationRevision) || event.Result != "succeeded" ||
		event.OccurredAt.IsZero() {
		return ErrConfigurationInvalid
	}
	switch event.PrincipalType {
	case PrincipalHuman:
		if !ValidConfigurationIdentifier(event.UserID) || event.RuntimeID != "" || event.ApplicationKey != "" {
			return ErrConfigurationInvalid
		}
	case PrincipalRuntime:
		if !ValidConfigurationIdentifier(event.UserID) || !ValidConfigurationIdentifier(event.RuntimeID) ||
			event.ApplicationKey != "" {
			return ErrConfigurationInvalid
		}
	default:
		return ErrConfigurationInvalid
	}
	for _, value := range []string{
		event.RouteKey, event.RouteRevision, event.ConnectionKey, event.ConnectionRevision,
		event.PricingRevision, event.SecretID, event.GrantID,
	} {
		if value != "" && !ValidConfigurationIdentifier(value) {
			return ErrConfigurationInvalid
		}
	}
	if event.Purpose != "" && event.Purpose != "native_model_provider" {
		return ErrConfigurationInvalid
	}
	return nil
}

func (principal ManagementPrincipal) Allows(capability string) bool {
	_, ok := principal.Capabilities[capability]
	return ok
}

func (principal ManagementPrincipal) Validate(capability string) error {
	if !ValidConfigurationIdentifier(principal.TenantID) || !ValidConfigurationIdentifier(principal.SubjectID) ||
		!ValidConfigurationIdentifier(principal.AuthorizationRevision) || !principal.Allows(capability) {
		return ErrForbidden
	}
	return nil
}

type ProviderConnectionRevision struct {
	TenantID           string
	ConnectionKey      string
	ConnectionRevision string
	Provider           string
	Upstream           string
	CredentialSecretID string
	CredentialGrantID  string
	CredentialPurpose  string
	AuthScheme         string
	AuthHeaderName     string
	Status             string
}

func (connection ProviderConnectionRevision) Validate() error {
	for _, value := range []string{
		connection.TenantID, connection.ConnectionKey, connection.ConnectionRevision,
		connection.Provider, connection.CredentialSecretID,
		connection.CredentialGrantID,
	} {
		if !ValidConfigurationIdentifier(value) {
			return ErrConfigurationInvalid
		}
	}
	if !safeValue(connection.Upstream, 2048) || !ValidConfigurationIdentifier(connection.Provider) ||
		connection.Status != providerConnectionActiveStatus && connection.Status != providerConnectionRevokedStatus ||
		connection.CredentialPurpose != "native_model_provider" {
		return ErrConfigurationInvalid
	}
	switch connection.AuthScheme {
	case "bearer", "x_api_key":
		if connection.AuthHeaderName != "" {
			return ErrConfigurationInvalid
		}
	case "custom_header":
		if !validAuthenticationHeader(connection.AuthHeaderName) {
			return ErrConfigurationInvalid
		}
	default:
		return ErrConfigurationInvalid
	}
	return nil
}

type PricingRevisionRecord struct {
	TenantID string
	Pricing  PricingSnapshot
	Status   string
}

func (pricing PricingRevisionRecord) Validate() error {
	if !ValidConfigurationIdentifier(pricing.TenantID) ||
		!ValidConfigurationIdentifier(pricing.Pricing.PricingRevision) ||
		pricing.Status != pricingRevisionPublishedStatus && pricing.Status != pricingRevisionRetiredStatus ||
		pricing.Pricing.Validate() != nil {
		return ErrConfigurationInvalid
	}
	return nil
}

type RouteDefinition struct {
	TenantID                    string
	RouteKey                    string
	RouteRevision               string
	ConnectionKey               string
	ConnectionRevision          string
	PricingRevision             string
	Protocol                    Protocol
	UpstreamModel               string
	MaxRequestBytes             int64
	MaxOutputTokens             int64
	MaxRequestsPerMinute        int64
	MaxConcurrentInvocations    int64
	MaxInvocationDurationMillis int64
	Status                      string
}

type CatalogRoute struct {
	TenantID        string
	RouteKey        string
	RouteRevision   string
	Protocol        Protocol
	Model           string
	MaxOutputTokens int64
}

func (route CatalogRoute) Validate() error {
	if !ValidConfigurationIdentifier(route.TenantID) ||
		!ValidConfigurationIdentifier(route.RouteKey) ||
		!ValidConfigurationIdentifier(route.RouteRevision) ||
		!route.Protocol.Valid() || !ValidProviderModelIdentifier(route.Model) ||
		route.MaxOutputTokens < 1 {
		return ErrConfigurationInvalid
	}
	return nil
}

func (route RouteDefinition) Validate() error {
	for _, value := range []string{
		route.TenantID, route.RouteKey, route.RouteRevision, route.ConnectionKey,
		route.ConnectionRevision, route.PricingRevision,
	} {
		if !ValidConfigurationIdentifier(value) {
			return ErrConfigurationInvalid
		}
	}
	if !ValidProviderModelIdentifier(route.UpstreamModel) ||
		route.Status != modelRoutePublishedStatus && route.Status != modelRouteDisabledStatus ||
		!route.Protocol.Valid() || route.MaxRequestBytes < 1 || route.MaxRequestBytes > MaximumRequestBytes ||
		route.MaxOutputTokens < 1 || (InvocationLimits{
		MaxRequestsPerMinute:        route.MaxRequestsPerMinute,
		MaxConcurrentInvocations:    route.MaxConcurrentInvocations,
		MaxInvocationDurationMillis: route.MaxInvocationDurationMillis,
	}).Validate() != nil {
		return ErrConfigurationInvalid
	}
	return nil
}

func ValidProviderModelIdentifier(value string) bool {
	if value == "" || len(value) > 256 || !isASCIIAlphaNumeric(rune(value[0])) {
		return false
	}
	for _, character := range value[1:] {
		if isASCIIAlphaNumeric(character) || strings.ContainsRune("._:/-@+", character) {
			continue
		}
		return false
	}
	return true
}

func ValidConfigurationIdentifier(value string) bool {
	if value == "" || len(value) > 191 || !isASCIIAlphaNumeric(rune(value[0])) {
		return false
	}
	for _, character := range value[1:] {
		if isASCIIAlphaNumeric(character) || strings.ContainsRune("._:-", character) {
			continue
		}
		return false
	}
	return true
}

func isASCIIAlphaNumeric(character rune) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9'
}

const (
	providerConnectionActiveStatus  = "active"
	providerConnectionRevokedStatus = "revoked"
	pricingRevisionPublishedStatus  = "published"
	pricingRevisionRetiredStatus    = "retired"
	modelRoutePublishedStatus       = "published"
	modelRouteDisabledStatus        = "disabled"
)
