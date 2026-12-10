package modelgateway

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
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
	expectedRevision int64,
) (ConfigurationMutation, error) {
	if expectedRevision < 1 || expectedRevision == math.MaxInt64 {
		return ConfigurationMutation{}, ErrConfigurationInvalid
	}
	return newConfigurationMutation(
		principal, CapabilityPricingManage, OperationPricingRetire, mutationID,
		PricingRetireFingerprint(principal.TenantID, pricingRevision, expectedRevision),
	)
}

func NewConnectionRevokeMutation(
	principal ManagementPrincipal,
	mutationID, connectionKey, connectionRevision string,
	expectedRevision int64,
) (ConfigurationMutation, error) {
	if expectedRevision < 1 || expectedRevision == math.MaxInt64 {
		return ConfigurationMutation{}, ErrConfigurationInvalid
	}
	return newConfigurationMutation(
		principal, CapabilityConnectionManage, OperationConnectionRevoke, mutationID,
		ConnectionRevokeFingerprint(principal.TenantID, connectionKey, connectionRevision, expectedRevision),
	)
}

func NewRouteConfigurationMutation(
	principal ManagementPrincipal,
	mutationID string,
	route RouteDefinition,
	expectedRevision int64,
) (ConfigurationMutation, error) {
	if expectedRevision < 0 || expectedRevision == math.MaxInt64 || route.Revision != expectedRevision+1 {
		return ConfigurationMutation{}, ErrConfigurationInvalid
	}
	return newConfigurationMutation(
		principal, CapabilityRouteManage, OperationRoutePublish, mutationID,
		RouteConfigurationFingerprint(route, expectedRevision),
	)
}

func NewRouteDisableMutation(
	principal ManagementPrincipal,
	mutationID, routeKey, disabledRouteRevision string,
	expectedRevision int64,
) (ConfigurationMutation, error) {
	if expectedRevision < 1 || expectedRevision == math.MaxInt64 {
		return ConfigurationMutation{}, ErrConfigurationInvalid
	}
	return newConfigurationMutation(
		principal, CapabilityRouteManage, OperationRouteDisable, mutationID,
		RouteDisableFingerprint(principal.TenantID, routeKey, disabledRouteRevision, expectedRevision),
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
		strconv.FormatInt(connection.Revision, 10),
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
		strconv.FormatInt(pricing.Revision, 10),
	)
}

func ConnectionRevokeFingerprint(tenantID, connectionKey, connectionRevision string, expectedRevision int64) string {
	return ConfigurationFingerprint(
		OperationConnectionRevoke, tenantID, connectionKey, connectionRevision,
		strconv.FormatInt(expectedRevision, 10),
	)
}

func PricingRetireFingerprint(tenantID, pricingRevision string, expectedRevision int64) string {
	return ConfigurationFingerprint(
		OperationPricingRetire, tenantID, pricingRevision, strconv.FormatInt(expectedRevision, 10),
	)
}

func RouteConfigurationFingerprint(route RouteDefinition, expectedRevision int64) string {
	return ConfigurationFingerprint(
		OperationRoutePublish, route.TenantID, route.RouteKey, route.RouteRevision,
		strconv.FormatInt(expectedRevision, 10), strconv.FormatInt(route.Revision, 10),
		route.ConnectionKey, route.ConnectionRevision, route.PricingRevision, string(route.Protocol),
		route.UpstreamModel, strconv.FormatInt(route.MaxRequestBytes, 10),
		strconv.FormatInt(route.MaxOutputTokens, 10), strconv.FormatInt(route.MaxRequestsPerMinute, 10),
		strconv.FormatInt(route.MaxConcurrentInvocations, 10),
		strconv.FormatInt(route.MaxInvocationDurationMillis, 10), route.Status,
	)
}

func RouteDisableFingerprint(tenantID, routeKey, disabledRouteRevision string, expectedRevision int64) string {
	return ConfigurationFingerprint(
		OperationRouteDisable, tenantID, routeKey, disabledRouteRevision, strconv.FormatInt(expectedRevision, 10),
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
	Revision           int64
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
	if !safeValue(connection.Upstream, 2048) || !ValidConfigurationIdentifier(connection.Provider) || connection.Revision < 1 ||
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
	Revision int64
}

func (pricing PricingRevisionRecord) Validate() error {
	if !ValidConfigurationIdentifier(pricing.TenantID) ||
		!ValidConfigurationIdentifier(pricing.Pricing.PricingRevision) ||
		pricing.Status != pricingRevisionPublishedStatus && pricing.Status != pricingRevisionRetiredStatus || pricing.Revision < 1 ||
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
	Revision                    int64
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
	if !ValidProviderModelIdentifier(route.UpstreamModel) || route.Revision < 1 ||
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
