package modelgateway

import (
	"context"
	"errors"

	"github.com/domainry/praxis-identity/serviceidentity"
)

type PraxisServiceTokenSource struct {
	client *serviceidentity.Client
}

func NewPraxisServiceTokenSource(client *serviceidentity.Client) (*PraxisServiceTokenSource, error) {
	if client == nil {
		return nil, errors.New("Praxis service identity client is required")
	}
	return &PraxisServiceTokenSource{client: client}, nil
}

func (source *PraxisServiceTokenSource) Token(ctx context.Context, request ServiceTokenRequest) (ServiceToken, error) {
	if source == nil || source.client == nil || ctx == nil || request.TenantID == "" || request.Audience == "" ||
		len(request.Grants) == 0 || len(request.Grants) > 16 {
		return ServiceToken{}, serviceidentity.ErrExchange
	}
	grants := make([]serviceidentity.Grant, len(request.Grants))
	for index, grant := range request.Grants {
		if grant.Resource == "" || grant.Action == "" {
			return ServiceToken{}, serviceidentity.ErrExchange
		}
		grants[index] = serviceidentity.Grant{Resource: grant.Resource, Action: grant.Action}
	}
	token, err := source.client.Token(ctx, request.TenantID, request.Audience, grants)
	if err != nil {
		return ServiceToken{}, err
	}
	return ServiceToken{
		AccessToken: token.Bearer(), TenantID: request.TenantID,
		ApplicationKey: gatewayServiceApplication, Audience: request.Audience,
		Grants: append([]ServiceGrant(nil), request.Grants...), ExpiresAt: token.ExpiresAt(),
	}, nil
}

func (*PraxisServiceTokenSource) String() string { return "[service-token-source]" }

func (*PraxisServiceTokenSource) GoString() string { return "[service-token-source]" }
