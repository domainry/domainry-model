package runtimeprincipal

import (
	"context"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/domainry/praxis-identity/runtimeidentity"
	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	"github.com/domainry/praxis-llm-gateway/internal/httpapi"
)

type Config struct {
	Issuer                string
	TrustBundleFile       string
	Development           bool
	DevelopmentIssuerHost string
	DevelopmentHTTPHost   string
}

func (config Config) Validate() error {
	issuer, err := url.Parse(strings.TrimSpace(config.Issuer))
	if err != nil || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" ||
		issuer.RawPath != "" || strings.TrimSpace(config.TrustBundleFile) == "" ||
		!filepath.IsAbs(strings.TrimSpace(config.TrustBundleFile)) {
		return errors.New("runtime principal configuration is invalid")
	}
	host := strings.ToLower(strings.TrimSuffix(issuer.Hostname(), "."))
	loopback := host == "localhost" || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
	developmentIssuerHost := normalizeDevelopmentHost(config.DevelopmentIssuerHost)
	developmentHTTPHost := normalizeDevelopmentHost(config.DevelopmentHTTPHost)
	if config.DevelopmentIssuerHost != "" && developmentIssuerHost == "" ||
		config.DevelopmentHTTPHost != "" && developmentHTTPHost == "" ||
		!config.Development && (developmentIssuerHost != "" || developmentHTTPHost != "") {
		return errors.New("runtime principal development hosts are invalid")
	}
	developmentIssuer := config.Development && issuer.Scheme == "http" && (loopback || host == developmentIssuerHost)
	if issuer.Scheme != "https" && !developmentIssuer {
		return errors.New("runtime principal issuer must use HTTPS")
	}
	if loopback && !config.Development {
		return errors.New("loopback runtime principal issuer requires development mode")
	}
	return nil
}

type Authenticator struct {
	verifier *runtimeidentity.Verifier
	now      func() time.Time
}

func Open(config Config, replay runtimeidentity.ReplayStore) (*Authenticator, error) {
	if err := config.Validate(); err != nil || replay == nil {
		return nil, errors.New("runtime principal configuration is invalid")
	}
	developmentHTTPHosts := []string(nil)
	if host := normalizeDevelopmentHost(config.DevelopmentHTTPHost); host != "" {
		developmentHTTPHosts = []string{host}
	}
	verifier, err := runtimeidentity.LoadVerifierWithOptions(
		strings.TrimSpace(config.Issuer),
		strings.TrimSpace(config.TrustBundleFile),
		replay,
		runtimeidentity.VerifierOptions{
			Development:          config.Development,
			DevelopmentHTTPHosts: developmentHTTPHosts,
		},
	)
	if err != nil {
		return nil, err
	}
	return &Authenticator{verifier: verifier, now: func() time.Time { return time.Now().UTC() }}, nil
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

func (authenticator *Authenticator) Authenticate(
	ctx context.Context,
	request httpapi.RuntimeAuthenticationRequest,
) (domain.RuntimePrincipal, error) {
	if authenticator == nil || authenticator.verifier == nil || authenticator.now == nil || ctx == nil {
		return domain.RuntimePrincipal{}, domain.ErrForbidden
	}
	principal, err := authenticator.verifier.VerifyRequest(
		ctx, request.AccessToken, request.DPoPProof, request.Method, request.TargetURI,
		domain.GatewayAudience, domain.CapabilityInvoke, authenticator.now().UTC(),
	)
	grant, allowed := principal.Grant(domain.CapabilityInvoke)
	if err != nil || !allowed || len(grant.DataScopes) != 1 || grant.DataScopes[0] != "owner" ||
		principal.Assurance != runtimeidentity.RuntimeKeyAssurance {
		return domain.RuntimePrincipal{}, domain.ErrForbidden
	}
	return domain.RuntimePrincipal{
		Type: domain.PrincipalRuntime, TenantID: principal.TenantID, UserID: principal.UserID,
		RuntimeID: principal.RuntimeID, AuthorizationRevision: principal.Authorization.AuthorizationRevision,
		Capabilities: map[string]struct{}{domain.CapabilityInvoke: {}},
	}, nil
}
