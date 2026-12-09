package modelgateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	guardServiceAudience      = "praxis-llm-guard"
	guardContextResource      = "guard_context"
	guardContextAction        = "evaluate"
	guardContextPath          = "/v1/contexts/evaluate"
	maximumGuardResponseBytes = 64 * 1024
)

var ErrContextClientConfiguration = errors.New("context admission client configuration is invalid")

type ContextClientConfig struct {
	Endpoint        string
	Development     bool
	DevelopmentHost string
}

type ContextClient struct {
	endpoint *url.URL
	tokens   ServiceTokenSource
	client   *http.Client
	now      func() time.Time
}

func NewContextClient(ctx context.Context, config ContextClientConfig, tokens ServiceTokenSource) (*ContextClient, error) {
	return newContextClient(ctx, config, tokens, net.DefaultResolver, &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second})
}

func newContextClient(
	ctx context.Context,
	config ContextClientConfig,
	tokens ServiceTokenSource,
	resolver IPResolver,
	dialer NetworkDialer,
) (*ContextClient, error) {
	if ctx == nil || tokens == nil || resolver == nil || dialer == nil {
		return nil, ErrContextClientConfiguration
	}
	endpoint, host, port, err := resolveInternalServiceEndpoint(
		config.Endpoint, config.Development, config.DevelopmentHost, ErrContextClientConfiguration,
	)
	if err != nil {
		return nil, ErrContextClientConfiguration
	}
	addresses, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return nil, ErrContextClientConfiguration
	}
	pinned := make([]netip.Addr, 0, len(addresses))
	seen := make(map[netip.Addr]struct{}, len(addresses))
	developmentServiceHost := config.Development && host == normalizeConfiguredDevelopmentHost(config.DevelopmentHost)
	for _, address := range addresses {
		address = address.Unmap()
		if !allowedInternalServiceAddress(address, config.Development, developmentServiceHost) {
			return nil, ErrContextClientConfiguration
		}
		if _, exists := seen[address]; !exists {
			seen[address] = struct{}{}
			pinned = append(pinned, address)
		}
	}
	client := newPinnedServiceHTTPClient(
		host, port, pinned, dialer, ErrContextClientConfiguration,
	)
	client.Timeout = 15 * time.Second
	return &ContextClient{endpoint: endpoint, tokens: tokens, client: client, now: time.Now}, nil
}

func (client *ContextClient) CloseIdleConnections() {
	if client != nil && client.client != nil {
		client.client.CloseIdleConnections()
	}
}

func (client *ContextClient) AdmitContext(ctx context.Context, request domain.ContextAdmissionRequest) (domain.ContextAdmission, error) {
	if client == nil || client.endpoint == nil || client.tokens == nil || client.client == nil || client.now == nil || ctx == nil || request.Validate() != nil {
		return domain.ContextAdmission{}, domain.ErrContextRejected
	}
	tokenRequest := ServiceTokenRequest{
		TenantID: request.TenantID, Audience: guardServiceAudience,
		Grants: []ServiceGrant{{Resource: guardContextResource, Action: guardContextAction}},
	}
	token, err := client.tokens.Token(ctx, tokenRequest)
	if err != nil || !token.validForExact(
		tokenRequest, guardServiceAudience,
		ServiceGrant{Resource: guardContextResource, Action: guardContextAction}, client.now().UTC(),
	) {
		return domain.ContextAdmission{}, domain.ErrContextRejected
	}
	payload := contextAdmissionPayload{
		ContractVersion: "context-admission-v1",
		IdempotencyKey:  contextAdmissionID(request),
		RuntimeID:       request.RuntimeID, WorkspaceID: request.WorkspaceID, RequestID: request.RequestID,
		RouteKey: request.RouteKey, RouteRevision: request.RouteRevision,
		ContextID: request.Candidate.ContextID, Source: string(request.Candidate.Source),
		MediaType: request.Candidate.MediaType, Content: request.Candidate.Content,
	}
	body, err := json.Marshal(payload)
	if err != nil || len(body) == 0 || len(body) > 2<<20 {
		clear(body)
		return domain.ContextAdmission{}, domain.ErrContextRejected
	}
	defer clear(body)
	endpoint := client.endpoint.ResolveReference(&url.URL{Path: guardContextPath})
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return domain.ContextAdmission{}, domain.ErrContextRejected
	}
	httpRequest.Header.Set("Authorization", "Bearer "+token.AccessToken)
	httpRequest.Header.Set("Accept", "application/json")
	httpRequest.Header.Set("Content-Type", "application/json")
	response, err := client.client.Do(httpRequest)
	if err != nil {
		return domain.ContextAdmission{}, domain.ErrContextRejected
	}
	defer response.Body.Close()
	content, err := io.ReadAll(io.LimitReader(response.Body, maximumGuardResponseBytes+1))
	if err != nil || len(content) == 0 || len(content) > maximumGuardResponseBytes || response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" {
		clear(content)
		return domain.ContextAdmission{}, domain.ErrContextRejected
	}
	defer clear(content)
	mediaType, parameters, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/json" || len(parameters) != 0 {
		return domain.ContextAdmission{}, domain.ErrContextRejected
	}
	if rejectDuplicateJSONNames(content) != nil {
		return domain.ContextAdmission{}, domain.ErrContextRejected
	}
	var output contextAdmissionResponse
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&output) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		output.ContractVersion != "context-admission-v1" || output.ContextID != request.Candidate.ContextID ||
		output.Source != string(request.Candidate.Source) || output.ContextDigest != request.Candidate.Digest {
		return domain.ContextAdmission{}, domain.ErrContextRejected
	}
	return domain.ContextAdmission{
		ContextID: output.ContextID, Source: domain.ContextSource(output.Source),
		ContextDigest: output.ContextDigest, Allowed: output.Allowed, Verdict: output.Verdict,
	}, nil
}

func contextAdmissionID(request domain.ContextAdmissionRequest) string {
	identity := strings.Join([]string{
		"context-admission-v1", request.TenantID, request.RuntimeID, request.WorkspaceID,
		request.RequestID, request.RouteKey, request.RouteRevision, request.Candidate.ContextID,
		string(request.Candidate.Source), request.Candidate.Digest,
	}, "\n")
	digest := sha256.Sum256([]byte(identity))
	return "context-" + hex.EncodeToString(digest[:])
}

type contextAdmissionPayload struct {
	ContractVersion string `json:"contract_version"`
	IdempotencyKey  string `json:"idempotency_key"`
	RuntimeID       string `json:"runtime_id"`
	WorkspaceID     string `json:"workspace_id"`
	RequestID       string `json:"request_id"`
	RouteKey        string `json:"route_key"`
	RouteRevision   string `json:"route_revision"`
	ContextID       string `json:"context_id"`
	Source          string `json:"source"`
	MediaType       string `json:"media_type"`
	Content         string `json:"content"`
}

type contextAdmissionResponse struct {
	ContractVersion string   `json:"contract_version"`
	DecisionID      string   `json:"decision_id"`
	ContextID       string   `json:"context_id"`
	Source          string   `json:"source"`
	ContextDigest   string   `json:"context_digest"`
	Allowed         bool     `json:"allowed"`
	Verdict         string   `json:"verdict"`
	RiskLevel       string   `json:"risk_level"`
	ReasonCodes     []string `json:"reason_codes"`
	PolicyRevision  string   `json:"policy_revision"`
	DetectorRelease string   `json:"detector_release"`
	DecidedAt       int64    `json:"decided_at"`
}
