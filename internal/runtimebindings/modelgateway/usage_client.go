package modelgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

const (
	usageServiceAudience       = "praxis-llm-usage"
	usageServiceResource       = "usage"
	usageServiceAdmitAction    = "admit"
	usageServiceSettleAction   = "settle"
	usageServiceAdmissionPath  = "/api/usage-service/v1/admissions"
	usageServiceSettlementPath = "/api/usage-service/v1/settlements"
	maximumUsageResponseBytes  = 16 * 1024
	usageClientRequestTimeout  = 15 * time.Second
)

var ErrUsageClientConfiguration = errors.New("usage client configuration is invalid")

type UsageClientConfig struct {
	Endpoint        string
	Development     bool
	DevelopmentHost string
}

type UsageClient struct {
	endpoint *url.URL
	tokens   ServiceTokenSource
	client   *http.Client
	now      func() time.Time
}

func NewUsageClient(ctx context.Context, config UsageClientConfig, tokens ServiceTokenSource) (*UsageClient, error) {
	if ctx == nil || tokens == nil {
		return nil, ErrUsageClientConfiguration
	}
	return newUsageClient(ctx, config, tokens, net.DefaultResolver, &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second})
}

func newUsageClient(
	ctx context.Context,
	config UsageClientConfig,
	tokens ServiceTokenSource,
	resolver IPResolver,
	dialer NetworkDialer,
) (*UsageClient, error) {
	if ctx == nil || tokens == nil || resolver == nil || dialer == nil {
		return nil, ErrUsageClientConfiguration
	}
	endpoint, host, port, err := resolveInternalServiceEndpoint(
		config.Endpoint, config.Development, config.DevelopmentHost, ErrUsageClientConfiguration,
	)
	if err != nil {
		return nil, ErrUsageClientConfiguration
	}
	addresses, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return nil, ErrUsageClientConfiguration
	}
	pinned := make([]netip.Addr, 0, len(addresses))
	seen := make(map[netip.Addr]struct{}, len(addresses))
	developmentServiceHost := config.Development && host == normalizeConfiguredDevelopmentHost(config.DevelopmentHost)
	for _, address := range addresses {
		address = address.Unmap()
		if !allowedInternalServiceAddress(address, config.Development, developmentServiceHost) {
			return nil, ErrUsageClientConfiguration
		}
		if _, exists := seen[address]; !exists {
			seen[address] = struct{}{}
			pinned = append(pinned, address)
		}
	}
	client := newPinnedServiceHTTPClient(host, port, pinned, dialer, ErrUsageClientConfiguration)
	client.Timeout = usageClientRequestTimeout
	return &UsageClient{endpoint: endpoint, tokens: tokens, client: client, now: time.Now}, nil
}

func (client *UsageClient) CloseIdleConnections() {
	if client != nil && client.client != nil {
		client.client.CloseIdleConnections()
	}
}

func (client *UsageClient) Admit(ctx context.Context, request domain.AdmissionRequest) (domain.UsageAdmission, error) {
	if client == nil || ctx == nil || client.endpoint == nil || client.tokens == nil || client.client == nil ||
		client.now == nil || request.Validate() != nil {
		return domain.UsageAdmission{}, usageFailure("usage_invalid", false)
	}
	payload, err := json.Marshal(usageAdmissionPayload{
		RequestID: request.RequestID, UserID: request.UserID, RuntimeID: request.RuntimeID,
		RouteKey: request.RouteKey, RouteRevision: request.RouteRevision,
		ConnectionKey: request.ConnectionKey, ConnectionRevision: request.ConnectionRevision,
		Protocol: string(request.Protocol), Provider: request.Provider, ProviderModel: request.ProviderModel,
		MaxOutputTokens: request.RequestedOutputTokens, Pricing: pricingPayload(request.Pricing),
	})
	if err != nil {
		return domain.UsageAdmission{}, usageFailure("usage_invalid", false)
	}
	content, err := client.request(ctx, request.TenantID, usageServiceAdmitAction, usageServiceAdmissionPath, payload)
	if err != nil {
		return domain.UsageAdmission{}, err
	}
	var output usageAdmissionResponse
	if decodeUsageResponse(content, &output) != nil || output.RequestID != request.RequestID || output.CreatedAt.IsZero() ||
		!validUsageAdmissionResponse(output) {
		return domain.UsageAdmission{}, usageFailure("usage_response_invalid", false)
	}
	return domain.UsageAdmission{
		RequestID: output.RequestID, Allowed: output.Allowed, Reason: output.Reason,
		AdmissionDigest: output.AdmissionDigest,
	}, nil
}

func (client *UsageClient) Settle(ctx context.Context, evidence domain.SettlementEvidence) error {
	if client == nil || ctx == nil || client.endpoint == nil || client.tokens == nil || client.client == nil ||
		client.now == nil || evidence.Validate() != nil {
		return usageFailure("usage_invalid", false)
	}
	payload, err := json.Marshal(usageSettlementPayload{
		RequestID: evidence.RequestID, RouteKey: evidence.RouteKey, RouteRevision: evidence.RouteRevision,
		ConnectionKey: evidence.ConnectionKey, ConnectionRevision: evidence.ConnectionRevision,
		PricingRevision: evidence.PricingRevision, Protocol: string(evidence.Protocol),
		Provider: evidence.Provider, ProviderModel: evidence.ProviderModel, Outcome: evidence.Outcome,
		ReachedProvider: evidence.ReachedProvider, UsageSource: evidence.UsageSource, UsageTrusted: evidence.UsageTrusted,
		Tokens: usageTokenPayload{
			Input: evidence.InputTokens, Output: evidence.OutputTokens,
			CacheRead: evidence.CacheReadTokens, CacheWrite: evidence.CacheWriteTokens,
		},
		HTTPStatus: evidence.HTTPStatus, ErrorClass: evidence.ErrorClass,
		ProviderReference: evidence.ProviderReference, FirstTokenMillis: evidence.FirstTokenMillis,
		DurationMillis: evidence.DurationMillis, OccurredAt: evidence.OccurredAt,
	})
	if err != nil {
		return usageFailure("usage_invalid", false)
	}
	content, err := client.request(ctx, evidence.TenantID, usageServiceSettleAction, usageServiceSettlementPath, payload)
	if err != nil {
		return err
	}
	var output usageSettlementResponse
	if decodeUsageResponse(content, &output) != nil || output.RequestID != evidence.RequestID ||
		!domain.ValidConfigurationIdentifier(output.InvocationID) || output.RecordedAt.IsZero() {
		return usageFailure("usage_response_invalid", false)
	}
	return nil
}

func (client *UsageClient) request(
	ctx context.Context,
	tenantID string,
	action string,
	requestPath string,
	payload []byte,
) ([]byte, error) {
	grant := ServiceGrant{Resource: usageServiceResource, Action: action}
	tokenRequest := ServiceTokenRequest{TenantID: tenantID, Audience: usageServiceAudience, Grants: []ServiceGrant{grant}}
	token, err := client.tokens.Token(ctx, tokenRequest)
	if err != nil {
		return nil, usageFailure("usage_unavailable", true)
	}
	if !token.validForExact(tokenRequest, usageServiceAudience, grant, client.now().UTC()) {
		return nil, usageFailure("usage_unauthorized", false)
	}
	target := *client.endpoint
	target.Path = requestPath
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, usageFailure("usage_invalid", false)
	}
	request.Header.Set("Authorization", "Bearer "+token.AccessToken)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.client.Do(request)
	if err != nil {
		return nil, usageFailure("usage_unavailable", true)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		discardUsageResponse(response.Body)
		return nil, usageStatusFailure(response.StatusCode)
	}
	if !exactJSONContentType(response.Header.Get("Content-Type")) || response.Header.Get("Content-Encoding") != "" ||
		response.ContentLength == 0 || response.ContentLength > maximumUsageResponseBytes {
		discardUsageResponse(response.Body)
		return nil, usageFailure("usage_response_invalid", false)
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, maximumUsageResponseBytes+1))
	if err != nil || len(content) == 0 || len(content) > maximumUsageResponseBytes {
		return nil, usageFailure("usage_response_invalid", false)
	}
	return content, nil
}

func (*UsageClient) String() string   { return "[usage-client]" }
func (*UsageClient) GoString() string { return "[usage-client]" }

type usagePricingPayload struct {
	PricingRevision                    string `json:"pricing_revision"`
	Currency                           string `json:"currency"`
	InputProviderMicrosPerMillion      int64  `json:"input_provider_micros_per_million"`
	OutputProviderMicrosPerMillion     int64  `json:"output_provider_micros_per_million"`
	CacheReadProviderMicrosPerMillion  int64  `json:"cache_read_provider_micros_per_million"`
	CacheWriteProviderMicrosPerMillion int64  `json:"cache_write_provider_micros_per_million"`
	InputCreditUnitsPerMillion         int64  `json:"input_credit_units_per_million"`
	OutputCreditUnitsPerMillion        int64  `json:"output_credit_units_per_million"`
	CacheReadCreditUnitsPerMillion     int64  `json:"cache_read_credit_units_per_million"`
	CacheWriteCreditUnitsPerMillion    int64  `json:"cache_write_credit_units_per_million"`
}

func pricingPayload(value domain.PricingSnapshot) usagePricingPayload {
	return usagePricingPayload{
		PricingRevision: value.PricingRevision, Currency: value.Currency,
		InputProviderMicrosPerMillion:      value.InputProviderMicrosPerMillion,
		OutputProviderMicrosPerMillion:     value.OutputProviderMicrosPerMillion,
		CacheReadProviderMicrosPerMillion:  value.CacheReadProviderMicrosPerMillion,
		CacheWriteProviderMicrosPerMillion: value.CacheWriteProviderMicrosPerMillion,
		InputCreditUnitsPerMillion:         value.InputCreditUnitsPerMillion,
		OutputCreditUnitsPerMillion:        value.OutputCreditUnitsPerMillion,
		CacheReadCreditUnitsPerMillion:     value.CacheReadCreditUnitsPerMillion,
		CacheWriteCreditUnitsPerMillion:    value.CacheWriteCreditUnitsPerMillion,
	}
}

type usageAdmissionPayload struct {
	RequestID          string              `json:"request_id"`
	UserID             string              `json:"user_id"`
	RuntimeID          string              `json:"runtime_id"`
	RouteKey           string              `json:"route_key"`
	RouteRevision      string              `json:"route_revision"`
	ConnectionKey      string              `json:"connection_key"`
	ConnectionRevision string              `json:"connection_revision"`
	Protocol           string              `json:"protocol"`
	Provider           string              `json:"provider"`
	ProviderModel      string              `json:"provider_model"`
	MaxOutputTokens    int64               `json:"max_output_tokens"`
	Pricing            usagePricingPayload `json:"pricing"`
}

type usageTokenPayload struct {
	Input      int64 `json:"input"`
	Output     int64 `json:"output"`
	CacheRead  int64 `json:"cache_read"`
	CacheWrite int64 `json:"cache_write"`
}

type usageSettlementPayload struct {
	RequestID          string            `json:"request_id"`
	RouteKey           string            `json:"route_key"`
	RouteRevision      string            `json:"route_revision"`
	ConnectionKey      string            `json:"connection_key"`
	ConnectionRevision string            `json:"connection_revision"`
	PricingRevision    string            `json:"pricing_revision"`
	Protocol           string            `json:"protocol"`
	Provider           string            `json:"provider"`
	ProviderModel      string            `json:"provider_model"`
	Outcome            string            `json:"outcome"`
	ReachedProvider    bool              `json:"reached_provider"`
	UsageSource        string            `json:"usage_source"`
	UsageTrusted       bool              `json:"usage_trusted"`
	Tokens             usageTokenPayload `json:"tokens"`
	HTTPStatus         int               `json:"http_status"`
	ErrorClass         string            `json:"error_class"`
	ProviderReference  string            `json:"provider_reference"`
	FirstTokenMillis   int64             `json:"first_token_millis"`
	DurationMillis     int64             `json:"duration_millis"`
	OccurredAt         time.Time         `json:"occurred_at"`
}

type usageAdmissionResponse struct {
	RequestID       string    `json:"request_id"`
	Allowed         bool      `json:"allowed"`
	Reason          string    `json:"reason"`
	AdmissionDigest string    `json:"admission_digest"`
	Replayed        bool      `json:"replayed"`
	CreatedAt       time.Time `json:"created_at"`
}

type usageSettlementResponse struct {
	RequestID    string    `json:"request_id"`
	InvocationID string    `json:"invocation_id"`
	Replayed     bool      `json:"replayed"`
	RecordedAt   time.Time `json:"recorded_at"`
}

type usageClientError struct {
	class     string
	retryable bool
}

func (usageClientError) Error() string { return "usage service request failed" }

func (value usageClientError) SettlementErrorClass() string { return value.class }

func (value usageClientError) Retryable() bool { return value.retryable }

func usageFailure(class string, retryable bool) error {
	return usageClientError{class: class, retryable: retryable}
}

func usageStatusFailure(status int) error {
	switch {
	case status == http.StatusBadRequest:
		return usageFailure("usage_invalid", false)
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return usageFailure("usage_unauthorized", false)
	case status == http.StatusNotFound:
		return usageFailure("usage_not_found", false)
	case status == http.StatusConflict:
		return usageFailure("usage_conflict", false)
	case status == http.StatusTooManyRequests:
		return usageFailure("usage_rate_limited", true)
	case status >= 500 && status <= 599:
		return usageFailure("usage_unavailable", true)
	default:
		return usageFailure("usage_response_invalid", false)
	}
}

func validUsageAdmissionResponse(value usageAdmissionResponse) bool {
	if !validLowerHexDigest(value.AdmissionDigest) {
		return false
	}
	if value.Allowed {
		return value.Reason == "allowed"
	}
	return value.Reason == "not_configured" || value.Reason == "credit_limit_exceeded"
}

func validLowerHexDigest(value string) bool {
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

func exactJSONContentType(value string) bool {
	mediaType, parameters, err := mime.ParseMediaType(value)
	return err == nil && strings.EqualFold(mediaType, "application/json") && len(parameters) == 0
}

func decodeUsageResponse(content []byte, target any) error {
	if len(content) == 0 || rejectDuplicateJSONNames(content) != nil {
		return errors.New("usage response is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("usage response contains trailing data")
	}
	return nil
}

func rejectDuplicateJSONNames(value []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(value))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, compound := token.(json.Delim)
		if !compound {
			return nil
		}
		switch delimiter {
		case '{':
			seen := map[string]struct{}{}
			for decoder.More() {
				nameToken, err := decoder.Token()
				if err != nil {
					return err
				}
				name, valid := nameToken.(string)
				if !valid {
					return errors.New("JSON response member is invalid")
				}
				if _, duplicate := seen[name]; duplicate {
					return errors.New("JSON response member is duplicated")
				}
				seen[name] = struct{}{}
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		default:
			return errors.New("JSON response delimiter is invalid")
		}
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("JSON response contains trailing data")
	}
	return nil
}

func discardUsageResponse(body io.Reader) {
	if body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(body, maximumUsageResponseBytes+1))
	}
}
