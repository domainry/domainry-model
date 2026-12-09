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
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

const (
	controlServiceAudience         = "praxis-control"
	controlWorkspaceResource       = "runtime_workspace"
	controlWorkspaceAction         = "resolve"
	controlWorkspaceResolutionPath = "/api/control-service/v1/runtime-workspaces/resolve"
	maximumWorkspaceResponseBytes  = 4 << 10
)

var ErrControlWorkspaceClientConfiguration = errors.New("Control Workspace client configuration is invalid")

type ControlWorkspaceClientConfig struct {
	Endpoint        string
	Development     bool
	DevelopmentHost string
}

type ControlWorkspaceClient struct {
	endpoint *url.URL
	tokens   ServiceTokenSource
	client   *http.Client
	now      func() time.Time
}

type controlWorkspaceRequest struct {
	UserID      string `json:"user_id"`
	RuntimeID   string `json:"runtime_id"`
	WorkspaceID string `json:"workspace_id"`
}

type controlWorkspaceResponse struct {
	TenantID    string `json:"tenant_id"`
	UserID      string `json:"user_id"`
	RuntimeID   string `json:"runtime_id"`
	WorkspaceID string `json:"workspace_id"`
}

func NewControlWorkspaceClient(
	ctx context.Context,
	config ControlWorkspaceClientConfig,
	tokens ServiceTokenSource,
) (*ControlWorkspaceClient, error) {
	return newControlWorkspaceClient(
		ctx, config, tokens, net.DefaultResolver,
		&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second},
	)
}

func newControlWorkspaceClient(
	ctx context.Context,
	config ControlWorkspaceClientConfig,
	tokens ServiceTokenSource,
	resolver IPResolver,
	dialer NetworkDialer,
) (*ControlWorkspaceClient, error) {
	if ctx == nil || tokens == nil || resolver == nil || dialer == nil {
		return nil, ErrControlWorkspaceClientConfiguration
	}
	endpoint, host, port, err := resolveInternalServiceEndpoint(
		config.Endpoint, config.Development, config.DevelopmentHost, ErrControlWorkspaceClientConfiguration,
	)
	if err != nil {
		return nil, ErrControlWorkspaceClientConfiguration
	}
	addresses, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return nil, ErrControlWorkspaceClientConfiguration
	}
	pinned := make([]netip.Addr, 0, len(addresses))
	seen := make(map[netip.Addr]struct{}, len(addresses))
	developmentServiceHost := config.Development && host == normalizeConfiguredDevelopmentHost(config.DevelopmentHost)
	for _, address := range addresses {
		address = address.Unmap()
		if !allowedInternalServiceAddress(address, config.Development, developmentServiceHost) {
			return nil, ErrControlWorkspaceClientConfiguration
		}
		if _, exists := seen[address]; !exists {
			seen[address] = struct{}{}
			pinned = append(pinned, address)
		}
	}
	client := newPinnedServiceHTTPClient(host, port, pinned, dialer, ErrControlWorkspaceClientConfiguration)
	return &ControlWorkspaceClient{endpoint: endpoint, tokens: tokens, client: client, now: time.Now}, nil
}

func (client *ControlWorkspaceClient) CloseIdleConnections() {
	if client != nil && client.client != nil {
		client.client.CloseIdleConnections()
	}
}

func (client *ControlWorkspaceClient) Authorize(
	ctx context.Context,
	principal domain.RuntimePrincipal,
	workspaceID string,
) error {
	if client == nil || client.endpoint == nil || client.tokens == nil || client.client == nil || client.now == nil ||
		ctx == nil || principal.ValidateInvoke() != nil || !domain.ValidConfigurationIdentifier(workspaceID) {
		return domain.ErrForbidden
	}
	tokenRequest := ServiceTokenRequest{
		TenantID: principal.TenantID, Audience: controlServiceAudience,
		Grants: []ServiceGrant{{Resource: controlWorkspaceResource, Action: controlWorkspaceAction}},
	}
	token, err := client.tokens.Token(ctx, tokenRequest)
	if err != nil || !token.validForExact(
		tokenRequest, controlServiceAudience,
		ServiceGrant{Resource: controlWorkspaceResource, Action: controlWorkspaceAction}, client.now().UTC(),
	) {
		return domain.ErrForbidden
	}
	payload, err := json.Marshal(controlWorkspaceRequest{
		UserID: principal.UserID, RuntimeID: principal.RuntimeID, WorkspaceID: workspaceID,
	})
	if err != nil {
		return domain.ErrForbidden
	}
	defer clear(payload)
	target := *client.endpoint
	target.Path = controlWorkspaceResolutionPath
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(payload))
	if err != nil {
		return domain.ErrForbidden
	}
	request.Header.Set("Authorization", "Bearer "+token.AccessToken)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.client.Do(request)
	if err != nil {
		return domain.ErrForbidden
	}
	defer response.Body.Close()
	content, err := io.ReadAll(io.LimitReader(response.Body, maximumWorkspaceResponseBytes+1))
	if err != nil || len(content) == 0 || len(content) > maximumWorkspaceResponseBytes ||
		response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" {
		clear(content)
		return domain.ErrForbidden
	}
	defer clear(content)
	mediaType, parameters, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/json" || len(parameters) != 0 || rejectDuplicateJSONNames(content) != nil {
		return domain.ErrForbidden
	}
	var result controlWorkspaceResponse
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		result.TenantID != principal.TenantID || result.UserID != principal.UserID ||
		result.RuntimeID != principal.RuntimeID || result.WorkspaceID != workspaceID {
		return domain.ErrForbidden
	}
	return nil
}
