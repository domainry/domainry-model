package modelgateway

import (
	"context"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	"github.com/domainry/praxis-llm-gateway/internal/security/netpolicy"
)

const (
	DefaultConfigurationPageSize = 50
	MaximumConfigurationPageSize = 200
)

type ConnectionRevisionCursor struct {
	ConnectionKey      string
	ConnectionRevision string
}

type PricingRevisionCursor struct {
	PricingRevision string
}

type RouteCursor struct {
	RouteKey string
}

type ConnectionRevisionPageRequest struct {
	After *ConnectionRevisionCursor
	Limit int
}

type PricingRevisionPageRequest struct {
	After *PricingRevisionCursor
	Limit int
}

type RoutePageRequest struct {
	After *RouteCursor
	Limit int
}

type ConnectionRevisionPage struct {
	Items []domain.ProviderConnectionRevision
	Next  *ConnectionRevisionCursor
}

type PricingRevisionPage struct {
	Items []domain.PricingRevisionRecord
	Next  *PricingRevisionCursor
}

type RoutePage struct {
	Items []domain.RouteDefinition
	Next  *RouteCursor
}

type CatalogPage struct {
	Items []domain.CatalogRoute
	Next  *RouteCursor
}

type ListConnectionRevisionsCapabilities interface {
	ListConnectionRevisions(context.Context, string, ConnectionRevisionCursor, int) ([]domain.ProviderConnectionRevision, error)
}

type ListPricingRevisionsCapabilities interface {
	ListPricingRevisions(context.Context, string, PricingRevisionCursor, int) ([]domain.PricingRevisionRecord, error)
}

type ListRoutesCapabilities interface {
	ListRoutes(context.Context, string, RouteCursor, int) ([]domain.RouteDefinition, error)
}

type ListCatalogCapabilities interface {
	ListPublishedCatalogRoutes(context.Context, string, RouteCursor, int) ([]domain.CatalogRoute, error)
}

func ListCatalog(
	ctx context.Context,
	capabilities ListCatalogCapabilities,
	principal domain.CatalogPrincipal,
	request RoutePageRequest,
) (CatalogPage, error) {
	if ctx == nil || capabilities == nil || principal.Validate() != nil {
		return CatalogPage{}, domain.ErrForbidden
	}
	limit, err := configurationPageSize(request.Limit)
	if err != nil {
		return CatalogPage{}, err
	}
	after := RouteCursor{}
	if request.After != nil {
		after = *request.After
		if !domain.ValidConfigurationIdentifier(after.RouteKey) {
			return CatalogPage{}, domain.ErrConfigurationInvalid
		}
	}
	items, err := capabilities.ListPublishedCatalogRoutes(ctx, principal.TenantID, after, limit+1)
	if err != nil {
		return CatalogPage{}, err
	}
	if len(items) > limit+1 {
		return CatalogPage{}, domain.ErrForbidden
	}
	for _, item := range items {
		if item.Validate() != nil || item.TenantID != principal.TenantID {
			return CatalogPage{}, domain.ErrForbidden
		}
	}
	page := CatalogPage{Items: items}
	if len(items) > limit {
		page.Items = append([]domain.CatalogRoute(nil), items[:limit]...)
		last := page.Items[len(page.Items)-1]
		page.Next = &RouteCursor{RouteKey: last.RouteKey}
	}
	return page, nil
}

func ListConnectionRevisions(
	ctx context.Context,
	capabilities ListConnectionRevisionsCapabilities,
	principal domain.ManagementPrincipal,
	request ConnectionRevisionPageRequest,
) (ConnectionRevisionPage, error) {
	if ctx == nil || capabilities == nil || principal.Validate(domain.CapabilityConnectionManage) != nil {
		return ConnectionRevisionPage{}, domain.ErrForbidden
	}
	limit, err := configurationPageSize(request.Limit)
	if err != nil {
		return ConnectionRevisionPage{}, err
	}
	after := ConnectionRevisionCursor{}
	if request.After != nil {
		after = *request.After
		if !domain.ValidConfigurationIdentifier(after.ConnectionKey) ||
			!domain.ValidConfigurationIdentifier(after.ConnectionRevision) {
			return ConnectionRevisionPage{}, domain.ErrConfigurationInvalid
		}
	}
	items, err := capabilities.ListConnectionRevisions(ctx, principal.TenantID, after, limit+1)
	if err != nil {
		return ConnectionRevisionPage{}, err
	}
	if len(items) > limit+1 {
		return ConnectionRevisionPage{}, domain.ErrForbidden
	}
	for _, item := range items {
		if item.Validate() != nil || item.TenantID != principal.TenantID {
			return ConnectionRevisionPage{}, domain.ErrForbidden
		}
		if _, err := netpolicy.ParseHTTPSOrigin(item.Upstream); err != nil {
			return ConnectionRevisionPage{}, domain.ErrForbidden
		}
	}
	page := ConnectionRevisionPage{Items: items}
	if len(items) > limit {
		page.Items = append([]domain.ProviderConnectionRevision(nil), items[:limit]...)
		last := page.Items[len(page.Items)-1]
		page.Next = &ConnectionRevisionCursor{
			ConnectionKey: last.ConnectionKey, ConnectionRevision: last.ConnectionRevision,
		}
	}
	return page, nil
}

func ListPricingRevisions(
	ctx context.Context,
	capabilities ListPricingRevisionsCapabilities,
	principal domain.ManagementPrincipal,
	request PricingRevisionPageRequest,
) (PricingRevisionPage, error) {
	if ctx == nil || capabilities == nil || principal.Validate(domain.CapabilityPricingManage) != nil {
		return PricingRevisionPage{}, domain.ErrForbidden
	}
	limit, err := configurationPageSize(request.Limit)
	if err != nil {
		return PricingRevisionPage{}, err
	}
	after := PricingRevisionCursor{}
	if request.After != nil {
		after = *request.After
		if !domain.ValidConfigurationIdentifier(after.PricingRevision) {
			return PricingRevisionPage{}, domain.ErrConfigurationInvalid
		}
	}
	items, err := capabilities.ListPricingRevisions(ctx, principal.TenantID, after, limit+1)
	if err != nil {
		return PricingRevisionPage{}, err
	}
	if len(items) > limit+1 {
		return PricingRevisionPage{}, domain.ErrForbidden
	}
	for _, item := range items {
		if item.Validate() != nil || item.TenantID != principal.TenantID {
			return PricingRevisionPage{}, domain.ErrForbidden
		}
	}
	page := PricingRevisionPage{Items: items}
	if len(items) > limit {
		page.Items = append([]domain.PricingRevisionRecord(nil), items[:limit]...)
		last := page.Items[len(page.Items)-1]
		page.Next = &PricingRevisionCursor{PricingRevision: last.Pricing.PricingRevision}
	}
	return page, nil
}

func ListRoutes(
	ctx context.Context,
	capabilities ListRoutesCapabilities,
	principal domain.ManagementPrincipal,
	request RoutePageRequest,
) (RoutePage, error) {
	if ctx == nil || capabilities == nil || principal.Validate(domain.CapabilityRouteManage) != nil {
		return RoutePage{}, domain.ErrForbidden
	}
	limit, err := configurationPageSize(request.Limit)
	if err != nil {
		return RoutePage{}, err
	}
	after := RouteCursor{}
	if request.After != nil {
		after = *request.After
		if !domain.ValidConfigurationIdentifier(after.RouteKey) {
			return RoutePage{}, domain.ErrConfigurationInvalid
		}
	}
	items, err := capabilities.ListRoutes(ctx, principal.TenantID, after, limit+1)
	if err != nil {
		return RoutePage{}, err
	}
	if len(items) > limit+1 {
		return RoutePage{}, domain.ErrForbidden
	}
	for _, item := range items {
		if item.Validate() != nil || item.TenantID != principal.TenantID {
			return RoutePage{}, domain.ErrForbidden
		}
	}
	page := RoutePage{Items: items}
	if len(items) > limit {
		page.Items = append([]domain.RouteDefinition(nil), items[:limit]...)
		last := page.Items[len(page.Items)-1]
		page.Next = &RouteCursor{RouteKey: last.RouteKey}
	}
	return page, nil
}

func configurationPageSize(value int) (int, error) {
	if value == 0 {
		return DefaultConfigurationPageSize, nil
	}
	if value < 1 || value > MaximumConfigurationPageSize {
		return 0, domain.ErrConfigurationInvalid
	}
	return value, nil
}
