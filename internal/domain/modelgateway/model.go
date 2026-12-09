package modelgateway

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const CapabilityInvoke = "model.invoke"

const MaximumRequestBytes int64 = 16 * 1024 * 1024

var (
	ErrInvalidRequest        = errors.New("invalid model invocation")
	ErrForbidden             = errors.New("model invocation is forbidden")
	ErrRouteUnavailable      = errors.New("model route is unavailable")
	ErrCredentialUnavailable = errors.New("model credential is unavailable")
	ErrProviderUnavailable   = errors.New("model provider is unavailable")
	ErrProviderRejected      = errors.New("model provider rejected the request")
	ErrProviderResponse      = errors.New("model provider response is invalid")
	ErrProviderStream        = errors.New("model provider stream was interrupted")
	ErrSettlementPending     = errors.New("model settlement remains pending")
	ErrInvocationConflict    = errors.New("model invocation request conflicts with existing state")
	ErrInvocationInProgress  = errors.New("model invocation is already in progress")
	ErrInvocationCompleted   = errors.New("model invocation is already completed")
	ErrInvocationRateLimited = errors.New("model invocation rate limit exceeded")
	ErrInvocationConcurrency = errors.New("model invocation concurrency limit exceeded")
	ErrInvocationLimitState  = errors.New("model invocation limit state is unavailable")
	ErrContextRejected       = errors.New("model context admission rejected the request")
)

type PrincipalType string

const (
	PrincipalHuman   PrincipalType = "human"
	PrincipalRuntime PrincipalType = "runtime"
)

type RuntimePrincipal struct {
	Type                  PrincipalType
	TenantID              string
	UserID                string
	RuntimeID             string
	AuthorizationRevision string
	Capabilities          map[string]struct{}
}

func (principal RuntimePrincipal) Allows(capability string) bool {
	_, ok := principal.Capabilities[capability]
	return ok
}

func (principal RuntimePrincipal) ValidateInvoke() error {
	if principal.Type != PrincipalRuntime || !ValidConfigurationIdentifier(principal.TenantID) ||
		!ValidConfigurationIdentifier(principal.UserID) || !ValidConfigurationIdentifier(principal.RuntimeID) ||
		!ValidConfigurationIdentifier(principal.AuthorizationRevision) || !principal.Allows(CapabilityInvoke) {
		return ErrForbidden
	}
	return nil
}

type Protocol string

const (
	ProtocolOpenAIResponses Protocol = "openai_responses"
	ProtocolOpenAIChat      Protocol = "openai_chat"
	ProtocolAnthropic       Protocol = "anthropic_messages"
)

type RouteDecision struct {
	TenantID                    string
	RouteKey                    string
	RouteRevision               string
	ConnectionKey               string
	ConnectionRevision          string
	Provider                    string
	Pricing                     PricingSnapshot
	Protocol                    Protocol
	Upstream                    string
	UpstreamModel               string
	CredentialSecretID          string
	CredentialGrantID           string
	CredentialPurpose           string
	AuthScheme                  string
	AuthHeaderName              string
	AllowedMethods              []string
	AllowedPathPrefixes         []string
	MaxRequestBytes             int64
	MaxOutputTokens             int64
	MaxRequestsPerMinute        int64
	MaxConcurrentInvocations    int64
	MaxInvocationDurationMillis int64
	Status                      string
}

func (route RouteDecision) Validate() error {
	for _, value := range []string{
		route.TenantID, route.RouteKey, route.RouteRevision, route.ConnectionKey,
		route.ConnectionRevision, route.Provider,
		route.CredentialSecretID, route.CredentialGrantID,
	} {
		if !ValidConfigurationIdentifier(value) {
			return ErrRouteUnavailable
		}
	}
	if !ValidConfigurationIdentifier(route.Pricing.PricingRevision) || !safeValue(route.UpstreamModel, 256) {
		return ErrRouteUnavailable
	}
	if route.Status != "published" || !route.Protocol.Valid() || route.Pricing.Validate() != nil ||
		route.CredentialPurpose != "native_model_provider" ||
		route.MaxRequestBytes < 1 || route.MaxRequestBytes > MaximumRequestBytes || route.MaxOutputTokens < 1 ||
		(InvocationLimits{
			MaxRequestsPerMinute:        route.MaxRequestsPerMinute,
			MaxConcurrentInvocations:    route.MaxConcurrentInvocations,
			MaxInvocationDurationMillis: route.MaxInvocationDurationMillis,
		}).Validate() != nil || len(route.AllowedMethods) != 1 || route.AllowedMethods[0] != "POST" ||
		len(route.AllowedPathPrefixes) != 1 || route.AllowedPathPrefixes[0] != route.Protocol.ProviderPath() {
		return ErrRouteUnavailable
	}
	switch route.AuthScheme {
	case "bearer", "x_api_key":
		if route.AuthHeaderName != "" {
			return ErrRouteUnavailable
		}
	case "custom_header":
		if !validAuthenticationHeader(route.AuthHeaderName) {
			return ErrRouteUnavailable
		}
	default:
		return ErrRouteUnavailable
	}
	return nil
}

type RequestFacts struct {
	Model           string
	RequestedTokens int64
	Streaming       bool
	Contexts        []ContextCandidate
}

type ContextSource string

const (
	ContextToolResult    ContextSource = "tool_result"
	ContextWeb           ContextSource = "web"
	ContextKnowledgeBase ContextSource = "knowledge_base"
	ContextRepository    ContextSource = "repository"
	ContextAttachment    ContextSource = "attachment"
)

type ContextCandidate struct {
	ContextID string
	Source    ContextSource
	MediaType string
	Content   string
	Digest    string
}

func (candidate ContextCandidate) Validate() error {
	if !ValidConfigurationIdentifier(candidate.ContextID) || candidate.Source != ContextToolResult ||
		candidate.MediaType != "text/plain" || strings.TrimSpace(candidate.Content) == "" ||
		len(candidate.Content) > 1<<20 || !validHexDigest(candidate.Digest) {
		return ErrInvalidRequest
	}
	return nil
}

type ContextAdmissionRequest struct {
	TenantID      string
	RuntimeID     string
	WorkspaceID   string
	RequestID     string
	RouteKey      string
	RouteRevision string
	Candidate     ContextCandidate
}

func (request ContextAdmissionRequest) Validate() error {
	for _, value := range []string{request.TenantID, request.RuntimeID, request.WorkspaceID, request.RequestID, request.RouteKey, request.RouteRevision} {
		if !ValidConfigurationIdentifier(value) {
			return ErrInvalidRequest
		}
	}
	return request.Candidate.Validate()
}

type ContextAdmission struct {
	ContextID     string
	Source        ContextSource
	ContextDigest string
	Allowed       bool
	Verdict       string
}

func (admission ContextAdmission) Validate(candidate ContextCandidate) error {
	if admission.ContextID != candidate.ContextID || admission.Source != candidate.Source ||
		admission.ContextDigest != candidate.Digest || !admission.Allowed || admission.Verdict != "allow" {
		return ErrContextRejected
	}
	return nil
}

type InvocationLimits struct {
	MaxRequestsPerMinute        int64
	MaxConcurrentInvocations    int64
	MaxInvocationDurationMillis int64
}

func (limits InvocationLimits) Validate() error {
	if limits.MaxRequestsPerMinute < 1 || limits.MaxRequestsPerMinute > 100_000 ||
		limits.MaxConcurrentInvocations < 1 || limits.MaxConcurrentInvocations > 1_000 ||
		limits.MaxInvocationDurationMillis < 1_000 || limits.MaxInvocationDurationMillis > int64((5*time.Minute)/time.Millisecond) {
		return ErrInvalidRequest
	}
	return nil
}

func (limits InvocationLimits) LeaseDuration() time.Duration {
	if limits.Validate() != nil {
		return 0
	}
	return time.Duration(limits.MaxInvocationDurationMillis)*time.Millisecond + 30*time.Second
}

type InvocationLimitRequest struct {
	TenantID      string
	RequestID     string
	RouteKey      string
	RouteRevision string
	Limits        InvocationLimits
}

func (request InvocationLimitRequest) Validate() error {
	for _, value := range []string{request.TenantID, request.RequestID, request.RouteKey, request.RouteRevision} {
		if !safeValue(value, 256) {
			return ErrInvalidRequest
		}
	}
	return request.Limits.Validate()
}

type InvocationPermit struct {
	TenantID      string
	RequestID     string
	RouteKey      string
	RouteRevision string
	AcquiredAt    time.Time
	ExpiresAt     time.Time
}

func (permit InvocationPermit) Validate() error {
	for _, value := range []string{permit.TenantID, permit.RequestID, permit.RouteKey, permit.RouteRevision} {
		if !safeValue(value, 256) {
			return ErrInvalidRequest
		}
	}
	if permit.AcquiredAt.IsZero() || !permit.ExpiresAt.After(permit.AcquiredAt) || permit.ExpiresAt.Sub(permit.AcquiredAt) > 6*time.Minute {
		return ErrInvalidRequest
	}
	return nil
}

type UsageAdmission struct {
	RequestID       string
	Allowed         bool
	Reason          string
	AdmissionDigest string
}

func (admission UsageAdmission) Validate(requestID string) error {
	if admission.RequestID != requestID || !admission.Allowed || admission.Reason != "allowed" || !validHexDigest(admission.AdmissionDigest) {
		return ErrForbidden
	}
	return nil
}

type PricingSnapshot struct {
	PricingRevision                    string
	Currency                           string
	InputProviderMicrosPerMillion      int64
	OutputProviderMicrosPerMillion     int64
	CacheReadProviderMicrosPerMillion  int64
	CacheWriteProviderMicrosPerMillion int64
	InputCreditUnitsPerMillion         int64
	OutputCreditUnitsPerMillion        int64
	CacheReadCreditUnitsPerMillion     int64
	CacheWriteCreditUnitsPerMillion    int64
}

func (pricing PricingSnapshot) Validate() error {
	if !safeValue(pricing.PricingRevision, 200) || pricing.Currency != "USD" && pricing.Currency != "CNY" {
		return ErrInvalidRequest
	}
	for _, value := range []int64{
		pricing.InputProviderMicrosPerMillion, pricing.OutputProviderMicrosPerMillion,
		pricing.CacheReadProviderMicrosPerMillion, pricing.CacheWriteProviderMicrosPerMillion,
		pricing.InputCreditUnitsPerMillion, pricing.OutputCreditUnitsPerMillion,
		pricing.CacheReadCreditUnitsPerMillion, pricing.CacheWriteCreditUnitsPerMillion,
	} {
		if value < 0 {
			return ErrInvalidRequest
		}
	}
	if pricing.OutputCreditUnitsPerMillion == 0 {
		return ErrInvalidRequest
	}
	return nil
}

type AdmissionRequest struct {
	RequestID             string
	TenantID              string
	UserID                string
	RuntimeID             string
	RouteKey              string
	RouteRevision         string
	ConnectionKey         string
	ConnectionRevision    string
	Protocol              Protocol
	Provider              string
	ProviderModel         string
	RequestedOutputTokens int64
	Pricing               PricingSnapshot
}

func (request AdmissionRequest) Validate() error {
	for _, value := range []string{
		request.RequestID, request.TenantID, request.UserID, request.RuntimeID,
		request.RouteKey, request.RouteRevision, request.ConnectionKey, request.ConnectionRevision,
		request.Provider, request.ProviderModel,
	} {
		if !safeValue(value, 256) {
			return ErrInvalidRequest
		}
	}
	if !request.Protocol.Valid() || request.RequestedOutputTokens <= 0 || request.Pricing.Validate() != nil {
		return ErrInvalidRequest
	}
	return nil
}

type InvocationAttempt struct {
	RequestID             string
	TenantID              string
	UserID                string
	RuntimeID             string
	AuthorizationRevision string
	RouteKey              string
	RouteRevision         string
	ConnectionKey         string
	ConnectionRevision    string
	PricingRevision       string
	Protocol              Protocol
	Provider              string
	Model                 string
	RequestedOutputTokens int64
	Streaming             bool
	AdmissionDigest       string
}

type InvocationCompletion struct {
	TenantID            string
	RequestID           string
	ReachedProvider     bool
	HTTPStatus          int
	InputTokens         int64
	OutputTokens        int64
	CacheReadTokens     int64
	CacheCreationTokens int64
	UsageSource         string
	UsageTrusted        bool
	ProviderReference   string
	Outcome             string
	ErrorClass          string
	FirstTokenMillis    int64
	DurationMillis      int64
	Streaming           bool
	StreamStarted       bool
	StreamCompleted     bool
	OccurredAt          time.Time
}

type SettlementEnvelope struct {
	Attempt         InvocationAttempt
	Completion      InvocationCompletion
	DeliveryAttempt int64
}

type SettlementEvidence struct {
	TenantID           string
	RequestID          string
	RouteKey           string
	RouteRevision      string
	ConnectionKey      string
	ConnectionRevision string
	PricingRevision    string
	Protocol           Protocol
	Provider           string
	ProviderModel      string
	Outcome            string
	ReachedProvider    bool
	UsageSource        string
	UsageTrusted       bool
	InputTokens        int64
	OutputTokens       int64
	CacheReadTokens    int64
	CacheWriteTokens   int64
	HTTPStatus         int
	ErrorClass         string
	ProviderReference  string
	FirstTokenMillis   int64
	DurationMillis     int64
	Streaming          bool
	StreamStarted      bool
	StreamCompleted    bool
	OccurredAt         time.Time
}

func (evidence SettlementEvidence) Validate() error {
	for _, value := range []string{
		evidence.TenantID, evidence.RequestID, evidence.RouteKey, evidence.RouteRevision,
		evidence.ConnectionKey, evidence.ConnectionRevision, evidence.PricingRevision,
		evidence.Provider, evidence.ProviderModel, evidence.Outcome,
	} {
		if !safeValue(value, 256) {
			return ErrInvalidRequest
		}
	}
	if !evidence.Protocol.Valid() || evidence.InputTokens < 0 || evidence.OutputTokens < 0 ||
		evidence.CacheReadTokens < 0 || evidence.CacheWriteTokens < 0 ||
		evidence.HTTPStatus < 0 || evidence.HTTPStatus > 599 ||
		!safeOptionalValue(evidence.ErrorClass, 128) || !safeOptionalValue(evidence.ProviderReference, 256) ||
		evidence.FirstTokenMillis < 0 || evidence.DurationMillis < 0 ||
		evidence.FirstTokenMillis > evidence.DurationMillis || evidence.OccurredAt.IsZero() {
		return ErrInvalidRequest
	}
	if evidence.ReachedProvider {
		if evidence.UsageSource != "provider_response" && evidence.UsageSource != "unavailable" ||
			evidence.UsageTrusted != (evidence.UsageSource == "provider_response") {
			return ErrInvalidRequest
		}
	} else if evidence.HTTPStatus != 0 || evidence.InputTokens != 0 || evidence.OutputTokens != 0 ||
		evidence.CacheReadTokens != 0 || evidence.CacheWriteTokens != 0 || evidence.UsageTrusted ||
		evidence.UsageSource != "not_reached" || evidence.ProviderReference != "" || evidence.FirstTokenMillis != 0 ||
		evidence.StreamStarted || evidence.StreamCompleted {
		return ErrInvalidRequest
	}
	if !evidence.Streaming && (evidence.StreamStarted || evidence.StreamCompleted) ||
		evidence.StreamCompleted && !evidence.StreamStarted {
		return ErrInvalidRequest
	}
	return nil
}

func (envelope SettlementEnvelope) Evidence() (SettlementEvidence, error) {
	if envelope.Attempt.Validate() != nil || envelope.Completion.Validate() != nil || envelope.Attempt.Streaming != envelope.Completion.Streaming ||
		envelope.Attempt.TenantID != envelope.Completion.TenantID || envelope.Attempt.RequestID != envelope.Completion.RequestID {
		return SettlementEvidence{}, ErrInvalidRequest
	}
	return SettlementEvidence{
		TenantID: envelope.Attempt.TenantID, RequestID: envelope.Attempt.RequestID,
		RouteKey: envelope.Attempt.RouteKey, RouteRevision: envelope.Attempt.RouteRevision,
		ConnectionKey: envelope.Attempt.ConnectionKey, ConnectionRevision: envelope.Attempt.ConnectionRevision,
		PricingRevision: envelope.Attempt.PricingRevision, Protocol: envelope.Attempt.Protocol,
		Provider: envelope.Attempt.Provider, ProviderModel: envelope.Attempt.Model, Outcome: envelope.Completion.Outcome,
		ReachedProvider: envelope.Completion.ReachedProvider, UsageSource: envelope.Completion.UsageSource,
		UsageTrusted: envelope.Completion.UsageTrusted, InputTokens: envelope.Completion.InputTokens,
		OutputTokens: envelope.Completion.OutputTokens, CacheReadTokens: envelope.Completion.CacheReadTokens,
		CacheWriteTokens: envelope.Completion.CacheCreationTokens, HTTPStatus: envelope.Completion.HTTPStatus,
		ErrorClass: envelope.Completion.ErrorClass, ProviderReference: envelope.Completion.ProviderReference,
		FirstTokenMillis: envelope.Completion.FirstTokenMillis, DurationMillis: envelope.Completion.DurationMillis,
		Streaming: envelope.Completion.Streaming, StreamStarted: envelope.Completion.StreamStarted,
		StreamCompleted: envelope.Completion.StreamCompleted,
		OccurredAt:      envelope.Completion.OccurredAt,
	}, nil
}

type SecretUseRequest struct {
	TenantID           string
	UserID             string
	RuntimeID          string
	WorkspaceID        string
	SecretID           string
	GrantID            string
	RouteKey           string
	RouteRevision      string
	ConnectionKey      string
	ConnectionRevision string
	Purpose            string
}

func (request SecretUseRequest) Validate() error {
	for _, value := range []string{
		request.TenantID, request.UserID, request.RuntimeID, request.WorkspaceID,
		request.SecretID, request.GrantID, request.RouteKey,
		request.RouteRevision, request.ConnectionKey, request.ConnectionRevision,
	} {
		if !ValidConfigurationIdentifier(value) {
			return ErrCredentialUnavailable
		}
	}
	if request.Purpose != "native_model_provider" {
		return ErrCredentialUnavailable
	}
	return nil
}

type ProviderRequest struct {
	RequestID      string
	Protocol       Protocol
	Method         string
	ProviderPath   string
	RawQuery       string
	Headers        map[string][]string
	Body           []byte
	Upstream       string
	UpstreamModel  string
	AuthScheme     string
	AuthHeaderName string
	Credential     *SecretValue
	Streaming      bool
}

type ProviderStreamMetadata struct {
	HTTPStatus        int
	Headers           map[string][]string
	ProviderReference string
}

type ProviderResult struct {
	ReachedProvider     bool
	HTTPStatus          int
	Headers             map[string][]string
	Body                []byte
	InputTokens         int64
	OutputTokens        int64
	CacheReadTokens     int64
	CacheCreationTokens int64
	UsageSource         string
	UsageTrusted        bool
	ProviderReference   string
	FirstTokenMillis    int64
	DurationMillis      int64
	Streaming           bool
	StreamStarted       bool
	StreamCompleted     bool
}

type SecretValue struct {
	mutex     sync.Mutex
	value     []byte
	destroyed bool
}

func NewSecretValue(value []byte) (*SecretValue, error) {
	if len(value) == 0 {
		return nil, ErrCredentialUnavailable
	}
	return &SecretValue{value: append([]byte(nil), value...)}, nil
}

func (secret *SecretValue) WithBytes(use func([]byte) error) error {
	if secret == nil || use == nil {
		return ErrCredentialUnavailable
	}
	secret.mutex.Lock()
	defer secret.mutex.Unlock()
	if secret.destroyed {
		return ErrCredentialUnavailable
	}
	return use(secret.value)
}

func (secret *SecretValue) Destroy() {
	if secret == nil {
		return
	}
	secret.mutex.Lock()
	defer secret.mutex.Unlock()
	for index := range secret.value {
		secret.value[index] = 0
	}
	secret.value = nil
	secret.destroyed = true
}

func (secret *SecretValue) Destroyed() bool {
	if secret == nil {
		return true
	}
	secret.mutex.Lock()
	defer secret.mutex.Unlock()
	return secret.destroyed
}

func (*SecretValue) String() string { return "[redacted]" }

func (*SecretValue) GoString() string { return "[redacted]" }

func Normalize(value string) string { return strings.TrimSpace(value) }

func (protocol Protocol) String() string { return string(protocol) }

func (protocol Protocol) Valid() bool {
	switch protocol {
	case ProtocolOpenAIResponses, ProtocolOpenAIChat, ProtocolAnthropic:
		return true
	default:
		return false
	}
}

func (protocol Protocol) ProviderPath() string {
	switch protocol {
	case ProtocolOpenAIResponses:
		return "/v1/responses"
	case ProtocolOpenAIChat:
		return "/v1/chat/completions"
	case ProtocolAnthropic:
		return "/v1/messages"
	default:
		return ""
	}
}

func (principal RuntimePrincipal) String() string {
	return fmt.Sprintf("RuntimePrincipal{tenant=%q,user=%q,runtime=%q}", principal.TenantID, principal.UserID, principal.RuntimeID)
}

func (attempt InvocationAttempt) Validate() error {
	values := []string{
		attempt.RequestID, attempt.TenantID, attempt.UserID, attempt.RuntimeID, attempt.AuthorizationRevision,
		attempt.RouteKey, attempt.RouteRevision, attempt.ConnectionKey, attempt.ConnectionRevision,
		attempt.PricingRevision, attempt.Provider, attempt.Model,
	}
	for _, value := range values {
		if !safeValue(value, 256) {
			return ErrInvalidRequest
		}
	}
	if !attempt.Protocol.Valid() || attempt.RequestedOutputTokens <= 0 || !validHexDigest(attempt.AdmissionDigest) {
		return ErrInvalidRequest
	}
	return nil
}

func validHexDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' && character < 'a' || character > 'f' {
			return false
		}
	}
	return true
}

func (completion InvocationCompletion) Validate() error {
	if !safeValue(completion.TenantID, 256) || !safeValue(completion.RequestID, 256) || completion.HTTPStatus < 0 || completion.HTTPStatus > 599 ||
		completion.InputTokens < 0 || completion.OutputTokens < 0 || completion.CacheReadTokens < 0 || completion.CacheCreationTokens < 0 ||
		!safeOptionalValue(completion.ProviderReference, 256) || !safeOptionalValue(completion.ErrorClass, 128) ||
		completion.FirstTokenMillis < 0 || completion.DurationMillis < 0 || completion.FirstTokenMillis > completion.DurationMillis || completion.OccurredAt.IsZero() {
		return ErrInvalidRequest
	}
	if completion.ReachedProvider {
		if completion.UsageSource != "provider_response" && completion.UsageSource != "unavailable" ||
			completion.UsageTrusted != (completion.UsageSource == "provider_response") {
			return ErrInvalidRequest
		}
	} else if completion.HTTPStatus != 0 || completion.InputTokens != 0 || completion.OutputTokens != 0 ||
		completion.CacheReadTokens != 0 || completion.CacheCreationTokens != 0 || completion.UsageTrusted ||
		completion.UsageSource != "not_reached" || completion.ProviderReference != "" || completion.FirstTokenMillis != 0 ||
		completion.StreamStarted || completion.StreamCompleted {
		return ErrInvalidRequest
	}
	if !completion.Streaming && (completion.StreamStarted || completion.StreamCompleted) || completion.StreamCompleted && !completion.StreamStarted {
		return ErrInvalidRequest
	}
	switch completion.Outcome {
	case "success":
		if !completion.ReachedProvider || completion.HTTPStatus < 200 || completion.HTTPStatus >= 300 || !completion.UsageTrusted || completion.ErrorClass != "" ||
			completion.Streaming && !completion.StreamCompleted {
			return ErrInvalidRequest
		}
	case "failed":
		if completion.ErrorClass == "" {
			return ErrInvalidRequest
		}
	case "settlement_pending":
		if !completion.ReachedProvider || completion.HTTPStatus < 200 || completion.HTTPStatus >= 300 || completion.UsageTrusted || completion.ErrorClass != "usage_untrusted" ||
			completion.Streaming && !completion.StreamCompleted {
			return ErrInvalidRequest
		}
	default:
		return ErrInvalidRequest
	}
	return nil
}

func safeValue(value string, maximum int) bool {
	return value != "" && safeOptionalValue(value, maximum)
}

func safeOptionalValue(value string, maximum int) bool {
	if len(value) > maximum {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func validAuthenticationHeader(value string) bool {
	if value == "" || len(value) > 200 {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", character) {
			continue
		}
		return false
	}
	switch strings.ToLower(value) {
	case "authorization", "x-api-key", "x-goog-api-key", "host", "cookie", "set-cookie", "connection",
		"proxy-authorization", "proxy-authenticate", "transfer-encoding", "upgrade", "forwarded",
		"x-forwarded-for", "x-forwarded-host", "x-forwarded-proto":
		return false
	default:
		return true
	}
}
