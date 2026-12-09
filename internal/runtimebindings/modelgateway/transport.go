package modelgateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
	"github.com/domainry/praxis-llm-gateway/internal/security/netpolicy"
)

const (
	maximumProviderResponseBytes int64 = 32 * 1024 * 1024
	minimumCredentialBytes             = 16
	maximumCredentialBytes             = 4096
)

type IPResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type NetworkDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type Transport struct {
	client           *http.Client
	maximumBodyBytes int64
}

func NewTransport() *Transport {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	guard := &guardedDialer{resolver: net.DefaultResolver, dialer: dialer}
	roundTripper := &http.Transport{
		Proxy:                  nil,
		DialContext:            guard.DialContext,
		ForceAttemptHTTP2:      true,
		DisableCompression:     true,
		MaxIdleConns:           128,
		MaxIdleConnsPerHost:    32,
		MaxConnsPerHost:        64,
		IdleConnTimeout:        60 * time.Second,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  30 * time.Second,
		ExpectContinueTimeout:  1 * time.Second,
		MaxResponseHeaderBytes: 64 * 1024,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	client := &http.Client{
		Transport: roundTripper,
		Timeout:   5 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Transport{client: client, maximumBodyBytes: maximumProviderResponseBytes}
}

func (transport *Transport) CloseIdleConnections() {
	if transport != nil && transport.client != nil {
		transport.client.CloseIdleConnections()
	}
}

func (transport *Transport) Forward(ctx context.Context, request domain.ProviderRequest, sink handlers.ProviderStreamSink) (domain.ProviderResult, error) {
	startedAt := time.Now()
	finish := func(result domain.ProviderResult) domain.ProviderResult {
		result.DurationMillis = time.Since(startedAt).Milliseconds()
		return result
	}
	if transport == nil || transport.client == nil || request.Credential == nil || request.Streaming && sink == nil || request.Method != http.MethodPost || request.RawQuery != "" || request.ProviderPath == "" || !strings.HasPrefix(request.ProviderPath, "/") {
		return domain.ProviderResult{}, domain.ErrProviderUnavailable
	}
	origin, err := netpolicy.ParseHTTPSOrigin(request.Upstream)
	if err != nil {
		return domain.ProviderResult{}, domain.ErrProviderUnavailable
	}
	target := *origin
	target.Path = request.ProviderPath
	httpRequest, err := http.NewRequestWithContext(ctx, request.Method, target.String(), bytes.NewReader(request.Body))
	if err != nil {
		return domain.ProviderResult{}, domain.ErrProviderUnavailable
	}
	if err := setSafeRequestHeaders(httpRequest, request); err != nil {
		return domain.ProviderResult{}, err
	}

	var response *http.Response
	err = request.Credential.WithBytes(func(credential []byte) error {
		name, value, authErr := providerAuthorization(request, credential)
		if authErr != nil {
			return authErr
		}
		httpRequest.Header.Set(name, value)
		defer httpRequest.Header.Del(name)
		response, authErr = transport.client.Do(httpRequest)
		return authErr
	})
	if err != nil {
		if errors.Is(err, domain.ErrCredentialUnavailable) {
			return domain.ProviderResult{}, domain.ErrCredentialUnavailable
		}
		return finish(domain.ProviderResult{ReachedProvider: true, UsageSource: "unavailable"}), domain.ErrProviderUnavailable
	}
	defer response.Body.Close()

	result := domain.ProviderResult{
		ReachedProvider:   true,
		HTTPStatus:        response.StatusCode,
		Headers:           safeResponseHeaders(response.Header),
		ProviderReference: providerReference(response.Header),
		UsageSource:       "unavailable",
		Streaming:         request.Streaming,
	}
	if leaked, credentialErr := credentialAppears(request.Credential, []byte(result.ProviderReference)); credentialErr != nil {
		result.ProviderReference = ""
		return finish(result), domain.ErrCredentialUnavailable
	} else if leaked {
		result.ProviderReference = ""
		return finish(result), domain.ErrProviderResponse
	}
	if request.Streaming && response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices {
		if !isEventStream(response.Header) {
			return finish(result), domain.ErrProviderResponse
		}
		filteredSink, filterErr := newCredentialFilteringSink(request.Credential, sink, request.Protocol)
		if filterErr != nil {
			return finish(result), filterErr
		}
		defer filteredSink.Destroy()
		result, err = forwardProviderStream(ctx, response.Body, request.Protocol, filteredSink, result, transport.maximumBodyBytes, startedAt)
		if err == nil {
			err = filteredSink.Flush(ctx)
		}
		return finish(result), err
	}
	body, err := readBounded(response.Body, transport.maximumBodyBytes)
	if err != nil {
		return finish(result), domain.ErrProviderResponse
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		clear(body)
		return finish(result), domain.ErrProviderRejected
	}
	if !isJSONResponse(response.Header) {
		clear(body)
		return finish(result), domain.ErrProviderResponse
	}
	if leaked, credentialErr := credentialAppears(request.Credential, body); credentialErr != nil {
		clear(body)
		return finish(result), domain.ErrCredentialUnavailable
	} else if leaked {
		clear(body)
		return finish(result), domain.ErrProviderResponse
	}
	result.Body = body
	result.InputTokens, result.OutputTokens, result.CacheReadTokens, result.CacheCreationTokens, result.UsageTrusted = inspectProviderUsage(request.Protocol, body)
	if result.UsageTrusted {
		result.UsageSource = "provider_response"
	}
	return finish(result), nil
}

type guardedDialer struct {
	resolver IPResolver
	dialer   NetworkDialer
}

func (dialer *guardedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if dialer == nil || dialer.resolver == nil || dialer.dialer == nil || !strings.HasPrefix(network, "tcp") {
		return nil, netpolicy.ErrForbiddenDestination
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return nil, netpolicy.ErrForbiddenDestination
	}
	if literal := net.ParseIP(host); literal != nil {
		if !netpolicy.AllowedIP(literal) {
			return nil, netpolicy.ErrForbiddenDestination
		}
		return dialer.dialer.DialContext(ctx, network, net.JoinHostPort(literal.String(), port))
	}
	addresses, err := dialer.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return nil, netpolicy.ErrForbiddenDestination
	}
	for _, resolved := range addresses {
		if !netpolicy.AllowedAddr(resolved) {
			return nil, netpolicy.ErrForbiddenDestination
		}
	}
	return dialer.dialer.DialContext(ctx, network, net.JoinHostPort(addresses[0].String(), port))
}

func setSafeRequestHeaders(target *http.Request, source domain.ProviderRequest) error {
	contentTypes := headerValues(source.Headers, "content-type")
	if len(contentTypes) != 1 {
		return domain.ErrInvalidRequest
	}
	mediaType, _, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return domain.ErrInvalidRequest
	}
	target.Header.Set("Content-Type", "application/json")
	if source.Streaming {
		target.Header.Set("Accept", "text/event-stream")
	} else {
		target.Header.Set("Accept", "application/json")
	}
	target.Header.Set("User-Agent", "praxis-llm-gateway/1")
	if source.RequestID != "" {
		target.Header.Set("X-Request-ID", source.RequestID)
	}
	if source.Protocol == domain.ProtocolAnthropic {
		target.Header.Set("Anthropic-Version", "2023-06-01")
	}
	return nil
}

func providerAuthorization(request domain.ProviderRequest, credential []byte) (string, string, error) {
	if len(credential) < minimumCredentialBytes || len(credential) > maximumCredentialBytes {
		return "", "", domain.ErrCredentialUnavailable
	}
	for _, character := range credential {
		if character < 0x21 || character > 0x7e {
			return "", "", domain.ErrCredentialUnavailable
		}
	}
	value := string(credential)
	switch request.AuthScheme {
	case "bearer":
		return "Authorization", "Bearer " + value, nil
	case "x_api_key":
		return "X-API-Key", value, nil
	case "custom_header":
		if !validHeaderName(request.AuthHeaderName) || forbiddenAuthenticationHeader(request.AuthHeaderName) {
			return "", "", domain.ErrCredentialUnavailable
		}
		return request.AuthHeaderName, value, nil
	default:
		return "", "", domain.ErrCredentialUnavailable
	}
}

func validHeaderName(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", character) {
			continue
		}
		return false
	}
	return true
}

func forbiddenAuthenticationHeader(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "authorization", "x-api-key", "x-goog-api-key", "host", "cookie", "set-cookie", "connection", "proxy-authorization", "proxy-authenticate", "transfer-encoding", "upgrade", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto":
		return true
	default:
		return false
	}
}

func headerValues(headers map[string][]string, expected string) []string {
	var result []string
	for name, values := range headers {
		if strings.EqualFold(strings.TrimSpace(name), expected) {
			result = append(result, values...)
		}
	}
	return result
}

func readBounded(reader io.Reader, maximum int64) ([]byte, error) {
	if maximum <= 0 {
		return nil, domain.ErrProviderResponse
	}
	value, err := io.ReadAll(io.LimitReader(reader, maximum+1))
	if err != nil || int64(len(value)) > maximum {
		return nil, domain.ErrProviderResponse
	}
	return value, nil
}

func safeResponseHeaders(headers http.Header) map[string][]string {
	result := map[string][]string{}
	if values := headers.Values("Content-Type"); len(values) == 1 {
		mediaType, _, err := mime.ParseMediaType(values[0])
		if err == nil && (strings.EqualFold(mediaType, "application/json") || strings.EqualFold(mediaType, "text/event-stream")) {
			result["Content-Type"] = []string{strings.ToLower(mediaType)}
		}
	}
	return result
}

func isJSONResponse(headers http.Header) bool {
	values := headers.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(values[0])
	return err == nil && strings.EqualFold(mediaType, "application/json")
}

func isEventStream(headers http.Header) bool {
	values := headers.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(values[0])
	return err == nil && strings.EqualFold(mediaType, "text/event-stream")
}

func providerReference(headers http.Header) string {
	for _, name := range []string{"x-request-id", "request-id", "openai-request-id"} {
		values := headers.Values(name)
		if len(values) == 1 && safeReference(values[0]) {
			return values[0]
		}
	}
	return ""
}

func safeReference(value string) bool {
	if value == "" || len(value) > 200 {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '-' || character == '_' || character == '.' || character == ':' {
			continue
		}
		return false
	}
	return true
}

func inspectProviderUsage(protocol domain.Protocol, body []byte) (int64, int64, int64, int64, bool) {
	fields, err := topLevelFields(body)
	if err != nil {
		return 0, 0, 0, 0, false
	}
	usage, ok := fields["usage"]
	if !ok {
		return 0, 0, 0, 0, false
	}
	usageFields, err := topLevelFields(usage)
	if err != nil {
		return 0, 0, 0, 0, false
	}
	switch protocol {
	case domain.ProtocolOpenAIResponses:
		input, okInput := nonNegativeInteger(usageFields["input_tokens"])
		output, okOutput := nonNegativeInteger(usageFields["output_tokens"])
		cacheRead, okCache := nestedOptionalNonNegativeInteger(usageFields["input_tokens_details"], "cached_tokens")
		cacheCreation, okCreation := nestedOptionalNonNegativeInteger(usageFields["input_tokens_details"], "cache_write_tokens")
		return input, output, cacheRead, cacheCreation, okInput && okOutput && okCache && okCreation
	case domain.ProtocolOpenAIChat:
		input, okInput := nonNegativeInteger(usageFields["prompt_tokens"])
		output, okOutput := nonNegativeInteger(usageFields["completion_tokens"])
		cacheRead, okCache := nestedOptionalNonNegativeInteger(usageFields["prompt_tokens_details"], "cached_tokens")
		return input, output, cacheRead, 0, okInput && okOutput && okCache
	case domain.ProtocolAnthropic:
		input, okInput := nonNegativeInteger(usageFields["input_tokens"])
		output, okOutput := nonNegativeInteger(usageFields["output_tokens"])
		cacheRead, okRead := optionalNonNegativeInteger(usageFields, "cache_read_input_tokens")
		cacheCreation, okCreation := optionalNonNegativeInteger(usageFields, "cache_creation_input_tokens")
		return input, output, cacheRead, cacheCreation, okInput && okOutput && okRead && okCreation
	default:
		return 0, 0, 0, 0, false
	}
}

func nonNegativeInteger(raw json.RawMessage) (int64, bool) {
	var value int64
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil || value < 0 {
		return 0, false
	}
	return value, true
}

func optionalNonNegativeInteger(fields map[string]json.RawMessage, name string) (int64, bool) {
	raw, present := fields[name]
	if !present {
		return 0, true
	}
	return nonNegativeInteger(raw)
}

func nestedOptionalNonNegativeInteger(raw json.RawMessage, name string) (int64, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, true
	}
	fields, err := topLevelFields(raw)
	if err != nil {
		return 0, false
	}
	return optionalNonNegativeInteger(fields, name)
}
