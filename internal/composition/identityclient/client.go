package identityclient

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	identityprincipal "github.com/domainry/domainry-identity-sdk/authorization/principal"
	identityremote "github.com/domainry/domainry-identity-sdk/remote"
	"github.com/domainry/praxis-identity/serviceidentity"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

const permissionSourceOwner = "service:praxis-llm-gateway"

var carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")

type Config struct {
	Endpoint        string
	Issuer          string
	Audience        string
	CatalogTenantID string
	Development     bool
	DevelopmentHost string
}

func ConfigFromEnvironment() (Config, error) {
	development, err := parseBooleanEnvironment("PRAXIS_LLM_GATEWAY_DEVELOPMENT")
	if err != nil {
		return Config{}, err
	}
	config := Config{
		Endpoint:        strings.TrimSpace(os.Getenv("IDENTITY_ENDPOINT")),
		Issuer:          strings.TrimSpace(os.Getenv("IDENTITY_ISSUER")),
		Audience:        strings.TrimSpace(os.Getenv("IDENTITY_AUDIENCE")),
		CatalogTenantID: strings.TrimSpace(os.Getenv("PRAXIS_IDENTITY_CATALOG_TENANT_ID")),
		Development:     development,
		DevelopmentHost: strings.TrimSpace(os.Getenv("PRAXIS_LLM_GATEWAY_DEVELOPMENT_IDENTITY_HOST")),
	}
	if strings.TrimSpace(os.Getenv("IDENTITY_SERVICE_ACCESS_TOKEN")) != "" {
		return Config{}, errors.New("praxis-llm-gateway forbids static Identity service credentials")
	}
	if strings.TrimSpace(os.Getenv("IDENTITY_TENANT_ID")) != "" {
		return Config{}, errors.New("praxis-llm-gateway requires a global Identity application binding")
	}
	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

func (config Config) Validate() error {
	if strings.TrimSpace(config.Endpoint) == "" || strings.TrimSpace(config.Issuer) == "" ||
		strings.TrimSpace(config.Audience) != domain.GatewayAudience || strings.TrimSpace(config.CatalogTenantID) == "" {
		return errors.New("Identity endpoint, issuer, exact gateway audience, and permission catalog tenant are required")
	}
	_, err := validatedEndpoint(config.Endpoint, config.Development, config.DevelopmentHost)
	return err
}

type Client struct {
	binding       identitysdk.Binding
	authenticator identitysdk.PrincipalAuthenticator
	authorization identitysdk.Authorization
}

func Open(ctx context.Context, config Config) (*Client, error) {
	if ctx == nil || config.Validate() != nil {
		return nil, errors.New("Identity client configuration is invalid")
	}
	endpoint, err := validatedEndpoint(config.Endpoint, config.Development, config.DevelopmentHost)
	if err != nil {
		return nil, err
	}
	httpClient, err := hardenedHTTPClient(endpoint, config.Development, config.DevelopmentHost)
	if err != nil {
		return nil, err
	}
	factory := identityremote.NewFactory(identityremote.Config{
		Endpoint: endpoint.String(), Issuer: strings.TrimSpace(config.Issuer), Audience: domain.GatewayAudience,
		HTTPClient: httpClient, UserAgent: "praxis-llm-gateway", RequestTimeout: 10 * time.Second,
	})
	binding, err := factory.Open(ctx, identitysdk.ApplicationRef{ApplicationKey: identitysdk.ApplicationKey(domain.GatewayAudience)})
	if err != nil {
		return nil, err
	}
	closeOnError := func() { _ = binding.Close(context.Background()) }
	authenticator, err := identityprincipal.NewAuthenticator(binding, identityprincipal.Options{MaxCacheTTL: time.Minute})
	if err != nil {
		closeOnError()
		return nil, err
	}
	return &Client{binding: binding, authenticator: authenticator, authorization: binding.Authorization()}, nil
}

func (client *Client) Authenticator() identitysdk.PrincipalAuthenticator {
	if client == nil {
		return nil
	}
	return client.authenticator
}

func (client *Client) Authorization() identitysdk.Authorization {
	if client == nil {
		return nil
	}
	return client.authorization
}

func (client *Client) Close(ctx context.Context) error {
	if client == nil || client.binding == nil {
		return nil
	}
	return client.binding.Close(ctx)
}

func ReconcilePermissions(ctx context.Context, workload *serviceidentity.Client, tenantID string) error {
	if ctx == nil || workload == nil || strings.TrimSpace(tenantID) == "" {
		return errors.New("Identity permission catalog workload is unavailable")
	}
	snapshot, err := workload.PermissionSourceSnapshot(ctx, tenantID, permissionSourceOwner)
	if err != nil {
		return err
	}
	request, err := identitysdk.NewPermissionReconcileRequest(permissionSourceOwner, snapshot.SnapshotHash, permissionDefinitions())
	if err != nil {
		return err
	}
	receipt, err := workload.ReconcilePermissionCatalog(ctx, tenantID, request)
	if err != nil {
		return err
	}
	return receipt.ValidateFor(request)
}

func permissionDefinitions() []identitysdk.PermissionDefinition {
	return []identitysdk.PermissionDefinition{
		permissionDefinition(domain.CapabilityInvoke, "Invoke published models", "调用已发布模型", "公開モデルを呼び出す"),
		permissionDefinition(domain.CapabilityCatalogRead, "View published model catalog", "查看已发布模型目录", "公開モデルカタログを表示"),
		permissionDefinition(domain.CapabilityConnectionManage, "Manage model provider connections", "管理模型供应商连接", "モデルプロバイダー接続を管理"),
		permissionDefinition(domain.CapabilityPricingManage, "Manage model pricing", "管理模型定价", "モデル料金を管理"),
		permissionDefinition(domain.CapabilityRouteManage, "Manage model routes", "管理模型路由", "モデルルートを管理"),
	}
}

func permissionDefinition(capability, english, chinese, japanese string) identitysdk.PermissionDefinition {
	separator := strings.LastIndexByte(capability, '.')
	resource, operation := capability[:separator], capability[separator+1:]
	operationEnglish, operationChinese, operationJapanese := "Manage", "管理", "管理"
	if operation == "read" {
		operationEnglish, operationChinese, operationJapanese = "View", "查看", "表示"
	}
	return identitysdk.PermissionDefinition{
		PermissionKey: capability, ModuleKey: "model", GroupKey: resource,
		ResourceKey: resource, OperationKey: operation, Label: english,
		Description: english, Category: "Model Gateway", SourceKind: "module_http",
		GrantMode: "direct", ScopeKind: "none", DefaultLocale: "en",
		I18n: identitysdk.PermissionLocalizedText{
			"en":    {ModuleLabel: "Model Gateway", GroupLabel: "Model management", ResourceLabel: english, OperationLabel: operationEnglish, Label: english, Description: english},
			"zh-CN": {ModuleLabel: "模型网关", GroupLabel: "模型管理", ResourceLabel: chinese, OperationLabel: operationChinese, Label: chinese, Description: chinese},
			"ja":    {ModuleLabel: "モデルゲートウェイ", GroupLabel: "モデル管理", ResourceLabel: japanese, OperationLabel: operationJapanese, Label: japanese, Description: japanese},
		},
	}
}

func validatedEndpoint(raw string, development bool, developmentHost string) (*url.URL, error) {
	endpoint, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.RawPath != "" || endpoint.Path != "" && endpoint.Path != "/" {
		return nil, errors.New("Identity endpoint is invalid")
	}
	host := strings.ToLower(strings.TrimSuffix(endpoint.Hostname(), "."))
	configuredDevelopmentHost := normalizeDevelopmentHost(developmentHost)
	if host == "" || developmentHost != "" && configuredDevelopmentHost == "" ||
		!development && configuredDevelopmentHost != "" {
		return nil, errors.New("Identity endpoint host is invalid")
	}
	scheme := strings.ToLower(endpoint.Scheme)
	loopbackHost := host == "localhost" || host == "127.0.0.1" || host == "::1"
	developmentHTTP := development && scheme == "http" && (loopbackHost || host == configuredDevelopmentHost)
	if scheme != "https" && !developmentHTTP {
		return nil, errors.New("Identity endpoint must use HTTPS")
	}
	if loopbackHost && !development {
		return nil, errors.New("loopback Identity endpoint requires development mode")
	}
	port := endpoint.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	parsedPort, err := strconv.ParseUint(port, 10, 16)
	if err != nil || parsedPort == 0 {
		return nil, errors.New("Identity endpoint port is invalid")
	}
	endpoint.Scheme = scheme
	endpoint.Host = net.JoinHostPort(host, port)
	endpoint.Path = ""
	return endpoint, nil
}

func hardenedHTTPClient(endpoint *url.URL, development bool, developmentHost string) (*http.Client, error) {
	if endpoint == nil {
		return nil, errors.New("Identity endpoint is required")
	}
	host := endpoint.Hostname()
	port := endpoint.Port()
	configuredDevelopmentHost := normalizeDevelopmentHost(developmentHost)
	developmentServiceHost := development && configuredDevelopmentHost != "" && host == configuredDevelopmentHost
	resolver := net.DefaultResolver
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	dialContext := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, errors.New("Identity transport network is forbidden")
		}
		addressHost, addressPort, err := net.SplitHostPort(address)
		if err != nil || !strings.EqualFold(strings.TrimSuffix(addressHost, "."), host) || addressPort != port {
			return nil, errors.New("Identity transport destination changed")
		}
		addresses, err := resolveAddresses(ctx, resolver, host)
		if err != nil {
			return nil, errors.New("resolve Identity endpoint")
		}
		for _, address := range addresses {
			if !allowedIdentityAddress(address, development, host, developmentServiceHost) {
				continue
			}
			connection, err := dialer.DialContext(ctx, network, net.JoinHostPort(address.String(), port))
			if err == nil {
				return connection, nil
			}
		}
		return nil, errors.New("Identity endpoint has no allowed address")
	}
	transport := &http.Transport{
		Proxy: nil, DialContext: dialContext, ForceAttemptHTTP2: true,
		MaxIdleConns: 20, MaxIdleConnsPerHost: 10, MaxConnsPerHost: 20,
		IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func resolveAddresses(ctx context.Context, resolver *net.Resolver, host string) ([]netip.Addr, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{address.Unmap()}, nil
	}
	addresses, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	result := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		result = append(result, address.Unmap())
	}
	return result, nil
}

func allowedIdentityAddress(address netip.Addr, development bool, configuredHost string, developmentServiceHost bool) bool {
	if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalMulticast() || address.IsLinkLocalUnicast() || carrierGradeNAT.Contains(address) {
		return false
	}
	loopbackHost := configuredHost == "localhost" || configuredHost == "127.0.0.1" || configuredHost == "::1"
	if development && loopbackHost {
		return address.IsLoopback()
	}
	if developmentServiceHost {
		return address.IsPrivate()
	}
	return !address.IsLoopback()
}

func normalizeDevelopmentHost(raw string) string {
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

func parseBooleanEnvironment(name string) (bool, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" || value == "false" {
		return false, nil
	}
	if value == "true" {
		return true, nil
	}
	return false, errors.New(name + " must be true or false")
}
