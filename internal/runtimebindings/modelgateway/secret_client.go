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
	"net/url"
	"strconv"
	"strings"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

const (
	secretServiceAudience         = "praxis-secret"
	gatewayServiceApplication     = "praxis-llm-gateway"
	secretServiceResource         = "secret_value"
	secretServiceAction           = "use"
	secretServiceUsePath          = "/api/secret-service/v1/use"
	maximumSecretResponseBytes    = 4096
	maximumServiceTokenBytes      = 16 * 1024
	maximumServiceTokenTimeToLive = 5 * time.Minute
)

var ErrSecretClientConfiguration = errors.New("secret client configuration is invalid")

type ServiceGrant struct {
	Resource string
	Action   string
}

type ServiceTokenRequest struct {
	TenantID string
	Audience string
	Grants   []ServiceGrant
}

type ServiceToken struct {
	AccessToken    string
	TenantID       string
	ApplicationKey string
	Audience       string
	Grants         []ServiceGrant
	ExpiresAt      time.Time
}

func (ServiceToken) String() string   { return "[redacted]" }
func (ServiceToken) GoString() string { return "[redacted]" }

type ServiceTokenSource interface {
	Token(context.Context, ServiceTokenRequest) (ServiceToken, error)
}

type SecretClientConfig struct {
	Endpoint        string
	Development     bool
	DevelopmentHost string
}

type SecretClient struct {
	endpoint *url.URL
	tokens   ServiceTokenSource
	client   *http.Client
	now      func() time.Time
}

func NewSecretClient(ctx context.Context, config SecretClientConfig, tokens ServiceTokenSource) (*SecretClient, error) {
	if ctx == nil || tokens == nil {
		return nil, ErrSecretClientConfiguration
	}
	return newSecretClient(ctx, config, tokens, net.DefaultResolver, &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second})
}

func newSecretClient(
	ctx context.Context,
	config SecretClientConfig,
	tokens ServiceTokenSource,
	resolver IPResolver,
	dialer NetworkDialer,
) (*SecretClient, error) {
	if ctx == nil || tokens == nil || resolver == nil || dialer == nil {
		return nil, ErrSecretClientConfiguration
	}
	endpoint, host, port, err := resolveSecretEndpoint(config)
	if err != nil {
		return nil, ErrSecretClientConfiguration
	}
	addresses, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return nil, ErrSecretClientConfiguration
	}
	pinned := make([]netip.Addr, 0, len(addresses))
	seen := make(map[netip.Addr]struct{}, len(addresses))
	developmentServiceHost := config.Development && host == normalizeConfiguredDevelopmentHost(config.DevelopmentHost)
	for _, address := range addresses {
		address = address.Unmap()
		if !allowedInternalServiceAddress(address, config.Development, developmentServiceHost) {
			return nil, ErrSecretClientConfiguration
		}
		if _, exists := seen[address]; !exists {
			seen[address] = struct{}{}
			pinned = append(pinned, address)
		}
	}
	client := newPinnedServiceHTTPClient(host, port, pinned, dialer, ErrSecretClientConfiguration)
	return &SecretClient{endpoint: endpoint, tokens: tokens, client: client, now: time.Now}, nil
}

func (client *SecretClient) CloseIdleConnections() {
	if client != nil && client.client != nil {
		client.client.CloseIdleConnections()
	}
}

func (client *SecretClient) Use(ctx context.Context, request domain.SecretUseRequest) (*domain.SecretValue, error) {
	if client == nil || client.endpoint == nil || client.tokens == nil || client.client == nil || client.now == nil || ctx == nil || request.Validate() != nil {
		return nil, domain.ErrCredentialUnavailable
	}
	tokenRequest := ServiceTokenRequest{
		TenantID: request.TenantID,
		Audience: secretServiceAudience,
		Grants:   []ServiceGrant{{Resource: secretServiceResource, Action: secretServiceAction}},
	}
	token, err := client.tokens.Token(ctx, tokenRequest)
	if err != nil || !token.validFor(tokenRequest, client.now().UTC()) {
		return nil, domain.ErrCredentialUnavailable
	}
	payload, err := json.Marshal(secretUsePayload{
		UserID: request.UserID, RuntimeID: request.RuntimeID, WorkspaceID: request.WorkspaceID,
		GrantID: request.GrantID, SecretID: request.SecretID,
		RouteKey: request.RouteKey, RouteRevision: request.RouteRevision,
		ConnectionKey: request.ConnectionKey, ConnectionRevision: request.ConnectionRevision,
		Purpose: request.Purpose,
	})
	if err != nil {
		return nil, domain.ErrCredentialUnavailable
	}
	target := *client.endpoint
	target.Path = secretServiceUsePath
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, domain.ErrCredentialUnavailable
	}
	httpRequest.Header.Set("Authorization", "Bearer "+token.AccessToken)
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("Accept", "application/octet-stream")
	response, err := client.client.Do(httpRequest)
	if err != nil {
		return nil, domain.ErrCredentialUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || !exactOctetStream(response.Header.Get("Content-Type")) ||
		response.Header.Get("Content-Encoding") != "" || response.ContentLength == 0 || response.ContentLength > maximumSecretResponseBytes {
		discardSecretResponse(response.Body)
		return nil, domain.ErrCredentialUnavailable
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, maximumSecretResponseBytes+1))
	if err != nil || len(content) == 0 || len(content) > maximumSecretResponseBytes {
		eraseSecretBytes(content)
		return nil, domain.ErrCredentialUnavailable
	}
	defer eraseSecretBytes(content)
	secret, err := domain.NewSecretValue(content)
	if err != nil {
		return nil, domain.ErrCredentialUnavailable
	}
	return secret, nil
}

func (*SecretClient) String() string   { return "[secret-client]" }
func (*SecretClient) GoString() string { return "[secret-client]" }

type secretUsePayload struct {
	UserID             string `json:"user_id"`
	RuntimeID          string `json:"runtime_id"`
	WorkspaceID        string `json:"workspace_id"`
	GrantID            string `json:"grant_id"`
	SecretID           string `json:"secret_id"`
	RouteKey           string `json:"route_key"`
	RouteRevision      string `json:"route_revision"`
	ConnectionKey      string `json:"connection_key"`
	ConnectionRevision string `json:"connection_revision"`
	Purpose            string `json:"purpose"`
}

func (token ServiceToken) validFor(request ServiceTokenRequest, now time.Time) bool {
	return token.validForExact(
		request, secretServiceAudience,
		ServiceGrant{Resource: secretServiceResource, Action: secretServiceAction}, now,
	)
}

func (token ServiceToken) validForExact(
	request ServiceTokenRequest,
	audience string,
	grant ServiceGrant,
	now time.Time,
) bool {
	if request.TenantID == "" || request.Audience != audience || len(request.Grants) != 1 || request.Grants[0] != grant ||
		token.TenantID != request.TenantID || token.ApplicationKey != gatewayServiceApplication || token.Audience != request.Audience ||
		len(token.Grants) != 1 || token.Grants[0] != request.Grants[0] || now.IsZero() ||
		!token.ExpiresAt.After(now) || token.ExpiresAt.After(now.Add(maximumServiceTokenTimeToLive)) {
		return false
	}
	if len(token.AccessToken) < 16 || len(token.AccessToken) > maximumServiceTokenBytes || strings.TrimSpace(token.AccessToken) != token.AccessToken {
		return false
	}
	for _, character := range []byte(token.AccessToken) {
		if character <= 0x20 || character >= 0x7f {
			return false
		}
	}
	return true
}

func resolveSecretEndpoint(config SecretClientConfig) (*url.URL, string, string, error) {
	return resolveInternalServiceEndpoint(
		config.Endpoint, config.Development, config.DevelopmentHost, ErrSecretClientConfiguration,
	)
}

func resolveInternalServiceEndpoint(
	raw string,
	development bool,
	developmentHost string,
	configurationError error,
) (*url.URL, string, string, error) {
	raw = strings.TrimSpace(raw)
	parsed, err := url.Parse(raw)
	if err != nil || raw == "" || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.RawQuery != "" ||
		parsed.Fragment != "" || parsed.RawPath != "" || parsed.Path != "" && parsed.Path != "/" {
		return nil, "", "", configurationError
	}
	configuredDevelopmentHost := normalizeConfiguredDevelopmentHost(developmentHost)
	if developmentHost != "" && configuredDevelopmentHost == "" || !development && configuredDevelopmentHost != "" ||
		development && parsed.Scheme != "http" || !development && parsed.Scheme != "https" {
		return nil, "", "", configurationError
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if !validServiceHostname(host) {
		return nil, "", "", configurationError
	}
	loopbackHost := host == "localhost" || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
	if development && !loopbackHost && host != configuredDevelopmentHost {
		return nil, "", "", configurationError
	}
	port := parsed.Port()
	if port == "" {
		if development {
			port = "80"
		} else {
			port = "443"
		}
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return nil, "", "", configurationError
	}
	parsed.Host = net.JoinHostPort(host, port)
	parsed.Path = ""
	return parsed, host, port, nil
}

func validServiceHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.IsValid()
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' {
				continue
			}
			return false
		}
	}
	return true
}

var (
	cgnatPrefix         = netip.MustParsePrefix("100.64.0.0/10")
	awsIPv6MetadataAddr = netip.MustParseAddr("fd00:ec2::254")
)

func allowedInternalServiceAddress(address netip.Addr, development bool, developmentServiceHost bool) bool {
	address = address.Unmap()
	if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || cgnatPrefix.Contains(address) || address == awsIPv6MetadataAddr {
		return false
	}
	if development {
		return address.IsLoopback() || developmentServiceHost && address.IsPrivate()
	}
	return !address.IsLoopback()
}

func allowedSecretServiceAddress(address netip.Addr, development bool) bool {
	return allowedInternalServiceAddress(address, development, false)
}

func normalizeConfiguredDevelopmentHost(raw string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil || host == "localhost" {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, character := range label {
			if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' {
				continue
			}
			return ""
		}
	}
	return host
}

type pinnedServiceDialer struct {
	host               string
	port               string
	addresses          []netip.Addr
	dialer             NetworkDialer
	configurationError error
}

func (dialer *pinnedServiceDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if dialer == nil || dialer.dialer == nil || err != nil || host != dialer.host || port != dialer.port ||
		(network != "tcp" && network != "tcp4" && network != "tcp6") || len(dialer.addresses) == 0 {
		return nil, dialer.configurationFailure()
	}
	var last error
	for _, pinned := range dialer.addresses {
		connection, dialErr := dialer.dialer.DialContext(ctx, network, net.JoinHostPort(pinned.String(), dialer.port))
		if dialErr == nil {
			return connection, nil
		}
		last = dialErr
	}
	if last == nil {
		last = dialer.configurationFailure()
	}
	return nil, last
}

func (dialer *pinnedServiceDialer) configurationFailure() error {
	if dialer != nil && dialer.configurationError != nil {
		return dialer.configurationError
	}
	return ErrSecretClientConfiguration
}

func newPinnedServiceHTTPClient(
	host string,
	port string,
	addresses []netip.Addr,
	dialer NetworkDialer,
	configurationError error,
) *http.Client {
	roundTripper := &http.Transport{
		Proxy: nil,
		DialContext: (&pinnedServiceDialer{
			host: host, port: port, addresses: addresses, dialer: dialer, configurationError: configurationError,
		}).DialContext,
		ForceAttemptHTTP2:      true,
		DisableCompression:     true,
		MaxIdleConns:           32,
		MaxIdleConnsPerHost:    16,
		MaxConnsPerHost:        32,
		IdleConnTimeout:        60 * time.Second,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		ExpectContinueTimeout:  1 * time.Second,
		MaxResponseHeaderBytes: 16 * 1024,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Transport: roundTripper,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func exactOctetStream(value string) bool {
	mediaType, parameters, err := mime.ParseMediaType(value)
	return err == nil && strings.EqualFold(mediaType, "application/octet-stream") && len(parameters) == 0
}

func discardSecretResponse(body io.Reader) {
	if body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(body, maximumSecretResponseBytes+1))
	}
}

func eraseSecretBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
