package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/domainry/domainry-model/internal/persistence"
	model "github.com/domainry/domainry-model/sdk"
)

var ErrInvalid = errors.New("invalid request")

type Service struct {
	store *persistence.Store
	now   func() time.Time
}

func New(store *persistence.Store) (*Service, error) {
	if store == nil {
		return nil, errors.New("store is required")
	}
	return &Service{store: store, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (s *Service) ListModels(ctx context.Context, tenantID string) (model.CatalogPage, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return model.CatalogPage{}, ErrInvalid
	}
	items, err := s.store.ListModels(ctx, tenantID, false)
	if err != nil {
		return model.CatalogPage{}, err
	}
	return model.CatalogPage{Items: items, Total: len(items)}, nil
}

func (s *Service) CreateModel(ctx context.Context, request model.ModelWriteRequest, idempotencyKey, callerID string) (model.CatalogEntry, bool, error) {
	request = normalizeModelRequest(request)
	if err := validateModelRequest(request, false); err != nil || strings.TrimSpace(idempotencyKey) == "" || strings.TrimSpace(callerID) == "" {
		return model.CatalogEntry{}, false, ErrInvalid
	}
	modelID, err := randomID("model")
	if err != nil {
		return model.CatalogEntry{}, false, err
	}
	now := s.now()
	entry := modelFromRequest(request)
	entry.ModelID = modelID
	entry.Status = "active"
	entry.Version = 1
	entry.CreatedAt = now
	entry.UpdatedAt = now
	fingerprint, err := fingerprint(request)
	if err != nil {
		return model.CatalogEntry{}, false, err
	}
	eventID, err := randomID("evt")
	if err != nil {
		return model.CatalogEntry{}, false, err
	}
	return s.store.SaveModel(ctx, entry, 0, "model.create:"+callerID, strings.TrimSpace(idempotencyKey), fingerprint, callerID, eventID, "model.created")
}

func (s *Service) UpdateModel(ctx context.Context, modelID string, request model.ModelWriteRequest, idempotencyKey, callerID string) (model.CatalogEntry, bool, error) {
	request = normalizeModelRequest(request)
	modelID = strings.TrimSpace(modelID)
	if modelID == "" || validateModelRequest(request, true) != nil || strings.TrimSpace(idempotencyKey) == "" || strings.TrimSpace(callerID) == "" {
		return model.CatalogEntry{}, false, ErrInvalid
	}
	current, err := s.store.Model(ctx, request.TenantID, modelID)
	if err != nil {
		return model.CatalogEntry{}, false, err
	}
	entry := modelFromRequest(request)
	entry.ModelID = current.ModelID
	entry.Status = current.Status
	entry.Version = request.ExpectedVersion + 1
	entry.CreatedAt = current.CreatedAt
	entry.UpdatedAt = s.now()
	fingerprint, err := fingerprint(struct {
		ModelID string                  `json:"model_id"`
		Request model.ModelWriteRequest `json:"request"`
	}{ModelID: modelID, Request: request})
	if err != nil {
		return model.CatalogEntry{}, false, err
	}
	eventID, err := randomID("evt")
	if err != nil {
		return model.CatalogEntry{}, false, err
	}
	return s.store.SaveModel(ctx, entry, request.ExpectedVersion, "model.update:"+callerID, strings.TrimSpace(idempotencyKey), fingerprint, callerID, eventID, "model.updated")
}

func (s *Service) SetModelStatus(ctx context.Context, modelID string, request model.ModelStatusRequest, idempotencyKey, callerID string) (model.CatalogEntry, bool, error) {
	modelID = strings.TrimSpace(modelID)
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.Status = strings.TrimSpace(request.Status)
	if modelID == "" || request.TenantID == "" || request.ExpectedVersion < 1 || (request.Status != "active" && request.Status != "disabled") || strings.TrimSpace(idempotencyKey) == "" || strings.TrimSpace(callerID) == "" {
		return model.CatalogEntry{}, false, ErrInvalid
	}
	entry, err := s.store.Model(ctx, request.TenantID, modelID)
	if err != nil {
		return model.CatalogEntry{}, false, err
	}
	entry.Status = request.Status
	entry.Version = request.ExpectedVersion + 1
	entry.UpdatedAt = s.now()
	fingerprint, err := fingerprint(struct {
		ModelID string                   `json:"model_id"`
		Request model.ModelStatusRequest `json:"request"`
	}{ModelID: modelID, Request: request})
	if err != nil {
		return model.CatalogEntry{}, false, err
	}
	eventID, err := randomID("evt")
	if err != nil {
		return model.CatalogEntry{}, false, err
	}
	return s.store.SaveModel(ctx, entry, request.ExpectedVersion, "model.status:"+callerID, strings.TrimSpace(idempotencyKey), fingerprint, callerID, eventID, "model.status_changed")
}

func (s *Service) ListPolicies(ctx context.Context, tenantID string) (model.PolicyPage, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return model.PolicyPage{}, ErrInvalid
	}
	items, err := s.store.ListPolicies(ctx, tenantID, false)
	if err != nil {
		return model.PolicyPage{}, err
	}
	return model.PolicyPage{Items: items, Total: len(items)}, nil
}

func (s *Service) CreatePolicy(ctx context.Context, request model.PolicyWriteRequest, idempotencyKey, callerID string) (model.Policy, bool, error) {
	request = normalizePolicyRequest(request)
	if strings.TrimSpace(idempotencyKey) == "" || strings.TrimSpace(callerID) == "" {
		return model.Policy{}, false, ErrInvalid
	}
	if err := s.validatePolicyRequest(ctx, request, false); err != nil {
		return model.Policy{}, false, err
	}
	policyID, err := randomID("policy")
	if err != nil {
		return model.Policy{}, false, err
	}
	now := s.now()
	policy := policyFromRequest(request)
	policy.PolicyID = policyID
	policy.Status = "active"
	policy.Version = 1
	policy.CreatedAt = now
	policy.UpdatedAt = now
	fingerprint, err := fingerprint(request)
	if err != nil {
		return model.Policy{}, false, err
	}
	eventID, err := randomID("evt")
	if err != nil {
		return model.Policy{}, false, err
	}
	return s.store.SavePolicy(ctx, policy, 0, "policy.create:"+callerID, strings.TrimSpace(idempotencyKey), fingerprint, callerID, eventID, "policy.created")
}

func (s *Service) UpdatePolicy(ctx context.Context, policyID string, request model.PolicyWriteRequest, idempotencyKey, callerID string) (model.Policy, bool, error) {
	request = normalizePolicyRequest(request)
	policyID = strings.TrimSpace(policyID)
	if policyID == "" || strings.TrimSpace(idempotencyKey) == "" || strings.TrimSpace(callerID) == "" {
		return model.Policy{}, false, ErrInvalid
	}
	if err := s.validatePolicyRequest(ctx, request, true); err != nil {
		return model.Policy{}, false, err
	}
	current, err := s.store.Policy(ctx, request.TenantID, policyID)
	if err != nil {
		return model.Policy{}, false, err
	}
	policy := policyFromRequest(request)
	policy.PolicyID = current.PolicyID
	policy.Status = current.Status
	policy.Version = request.ExpectedVersion + 1
	policy.CreatedAt = current.CreatedAt
	policy.UpdatedAt = s.now()
	fingerprint, err := fingerprint(struct {
		PolicyID string                   `json:"policy_id"`
		Request  model.PolicyWriteRequest `json:"request"`
	}{PolicyID: policyID, Request: request})
	if err != nil {
		return model.Policy{}, false, err
	}
	eventID, err := randomID("evt")
	if err != nil {
		return model.Policy{}, false, err
	}
	return s.store.SavePolicy(ctx, policy, request.ExpectedVersion, "policy.update:"+callerID, strings.TrimSpace(idempotencyKey), fingerprint, callerID, eventID, "policy.updated")
}

func (s *Service) SetPolicyStatus(ctx context.Context, policyID string, request model.ModelStatusRequest, idempotencyKey, callerID string) (model.Policy, bool, error) {
	policyID = strings.TrimSpace(policyID)
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.Status = strings.TrimSpace(request.Status)
	if policyID == "" || request.TenantID == "" || request.ExpectedVersion < 1 || (request.Status != "active" && request.Status != "disabled") || strings.TrimSpace(idempotencyKey) == "" || strings.TrimSpace(callerID) == "" {
		return model.Policy{}, false, ErrInvalid
	}
	policy, err := s.store.Policy(ctx, request.TenantID, policyID)
	if err != nil {
		return model.Policy{}, false, err
	}
	policy.Status = request.Status
	policy.Version = request.ExpectedVersion + 1
	policy.UpdatedAt = s.now()
	fingerprint, err := fingerprint(struct {
		PolicyID string                   `json:"policy_id"`
		Request  model.ModelStatusRequest `json:"request"`
	}{PolicyID: policyID, Request: request})
	if err != nil {
		return model.Policy{}, false, err
	}
	eventID, err := randomID("evt")
	if err != nil {
		return model.Policy{}, false, err
	}
	return s.store.SavePolicy(ctx, policy, request.ExpectedVersion, "policy.status:"+callerID, strings.TrimSpace(idempotencyKey), fingerprint, callerID, eventID, "policy.status_changed")
}

func (s *Service) Resolve(ctx context.Context, request model.ResolveRequest, callerID string) (model.RouteDecision, error) {
	request = normalizeResolveRequest(request)
	callerID = strings.TrimSpace(callerID)
	if request.TenantID == "" || request.Role == "" || callerID == "" {
		return model.RouteDecision{}, ErrInvalid
	}
	policies, err := s.store.ListPolicies(ctx, request.TenantID, true)
	if err != nil {
		return model.RouteDecision{}, err
	}
	models, err := s.store.ListModels(ctx, request.TenantID, true)
	if err != nil {
		return model.RouteDecision{}, err
	}
	decision := resolve(request, policies, models)
	revision, err := randomID("route")
	if err != nil {
		return model.RouteDecision{}, err
	}
	decision.RouteRevision = revision
	scopeHash, err := fingerprint(request)
	if err != nil {
		return model.RouteDecision{}, err
	}
	if err := s.store.RecordDecision(ctx, decision, request.TenantID, scopeHash, callerID, s.now()); err != nil {
		return model.RouteDecision{}, err
	}
	return decision, nil
}

func resolve(request model.ResolveRequest, policies []model.Policy, models []model.CatalogEntry) model.RouteDecision {
	matching := make([]model.Policy, 0, len(policies))
	for _, policy := range policies {
		if scopeMatches(policy.Scope, request) {
			matching = append(matching, policy)
		}
	}
	if len(matching) == 0 {
		return model.RouteDecision{Decision: "deny", Reason: "no_matching_policy"}
	}
	sort.Slice(matching, func(left, right int) bool {
		leftSpecificity := scopeSpecificity(matching[left].Scope)
		rightSpecificity := scopeSpecificity(matching[right].Scope)
		if leftSpecificity != rightSpecificity {
			return leftSpecificity > rightSpecificity
		}
		if matching[left].Priority != matching[right].Priority {
			return matching[left].Priority > matching[right].Priority
		}
		return matching[left].PolicyID < matching[right].PolicyID
	})
	policy := matching[0]
	allowed := stringSet(policy.AllowedModelIDs)
	candidates := make([]model.CatalogEntry, 0, len(models))
	for _, candidate := range models {
		if !allowed[candidate.ModelID] || (request.RequestedModelID != "" && candidate.ModelID != request.RequestedModelID) || !capabilitiesMatch(candidate.Capabilities, request.RequiredCapabilities) || !allowedValue(policy.AllowedProviders, candidate.Provider) || !allowedValue(policy.AllowedProtocols, candidate.Protocol) || exceedsPrice(policy, candidate) {
			continue
		}
		candidates = append(candidates, candidate)
	}
	if len(candidates) == 0 {
		reason := "no_eligible_model"
		if request.RequestedModelID != "" {
			reason = "requested_model_denied"
		}
		return model.RouteDecision{Decision: "deny", Reason: reason, PolicyID: policy.PolicyID, PolicyVersion: policy.Version}
	}
	preference := map[string]int{}
	for index, modelID := range policy.PreferredModelIDs {
		preference[modelID] = index + 1
	}
	sort.Slice(candidates, func(left, right int) bool {
		leftPreference, leftPreferred := preference[candidates[left].ModelID]
		rightPreference, rightPreferred := preference[candidates[right].ModelID]
		if leftPreferred != rightPreferred {
			return leftPreferred
		}
		if leftPreferred && leftPreference != rightPreference {
			return leftPreference < rightPreference
		}
		return candidates[left].Key < candidates[right].Key
	})
	selected := candidates[0]
	return model.RouteDecision{Decision: "allow", Reason: "selected", PolicyID: policy.PolicyID, PolicyVersion: policy.Version, Model: &selected}
}

func normalizeModelRequest(request model.ModelWriteRequest) model.ModelWriteRequest {
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.Key = strings.TrimSpace(request.Key)
	request.DisplayName = strings.TrimSpace(request.DisplayName)
	request.Provider = strings.TrimSpace(request.Provider)
	request.ProviderModel = strings.TrimSpace(request.ProviderModel)
	request.Protocol = strings.TrimSpace(request.Protocol)
	request.CredentialSecretID = strings.TrimSpace(request.CredentialSecretID)
	return request
}

func validateModelRequest(request model.ModelWriteRequest, update bool) error {
	if request.TenantID == "" || request.Key == "" || request.DisplayName == "" || request.Provider == "" || request.ProviderModel == "" || request.Protocol == "" || request.ContextWindow < 1 || request.MaxOutputTokens < 1 || request.InputMicrosPerMillion < 0 || request.OutputMicrosPerMillion < 0 || (update && request.ExpectedVersion < 1) {
		return ErrInvalid
	}
	if request.Provider == "aws_bedrock" || request.Provider == "sagemaker_tgi" {
		return ErrInvalid
	}
	for key := range request.Params {
		normalized := strings.ToLower(strings.TrimSpace(key))
		if normalized == "" || normalized == "active_provider" || normalized == "providers" || normalized == "goose_provider" || normalized == "goose_model" || strings.Contains(normalized, "secret") || strings.Contains(normalized, "token") || strings.Contains(normalized, "password") || strings.Contains(normalized, "credential") || strings.Contains(normalized, "api_key") {
			return ErrInvalid
		}
	}
	return nil
}

func modelFromRequest(request model.ModelWriteRequest) model.CatalogEntry {
	entry := model.CatalogEntry{
		TenantID: request.TenantID, Key: request.Key, DisplayName: request.DisplayName, Provider: request.Provider,
		ProviderModel: request.ProviderModel, Protocol: request.Protocol, Params: request.Params,
		Capabilities:  request.Capabilities,
		ContextWindow: request.ContextWindow, MaxOutputTokens: request.MaxOutputTokens,
		InputMicrosPerMillion: request.InputMicrosPerMillion, OutputMicrosPerMillion: request.OutputMicrosPerMillion,
	}
	if request.CredentialSecretID != "" {
		entry.Credential = &model.SecretReference{SecretID: request.CredentialSecretID}
	}
	return entry
}

func normalizePolicyRequest(request model.PolicyWriteRequest) model.PolicyWriteRequest {
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.Name = strings.TrimSpace(request.Name)
	request.Scope.OrganizationID = strings.TrimSpace(request.Scope.OrganizationID)
	request.Scope.UserID = strings.TrimSpace(request.Scope.UserID)
	request.Scope.Role = strings.TrimSpace(request.Scope.Role)
	request.Scope.WorkspaceID = strings.TrimSpace(request.Scope.WorkspaceID)
	request.AllowedModelIDs = normalizeStrings(request.AllowedModelIDs)
	request.PreferredModelIDs = normalizeStrings(request.PreferredModelIDs)
	request.AllowedProviders = normalizeStrings(request.AllowedProviders)
	request.AllowedProtocols = normalizeStrings(request.AllowedProtocols)
	return request
}

func (s *Service) validatePolicyRequest(ctx context.Context, request model.PolicyWriteRequest, update bool) error {
	if request.TenantID == "" || request.Name == "" || len(request.AllowedModelIDs) == 0 || request.MaximumInputMicros < 0 || request.MaximumOutputMicros < 0 || (update && request.ExpectedVersion < 1) {
		return ErrInvalid
	}
	allowed := stringSet(request.AllowedModelIDs)
	for _, modelID := range request.PreferredModelIDs {
		if !allowed[modelID] {
			return ErrInvalid
		}
	}
	entries, err := s.store.ListModels(ctx, request.TenantID, false)
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, entry := range entries {
		known[entry.ModelID] = true
	}
	for _, modelID := range request.AllowedModelIDs {
		if !known[modelID] {
			return ErrInvalid
		}
	}
	return nil
}

func policyFromRequest(request model.PolicyWriteRequest) model.Policy {
	return model.Policy{
		TenantID: request.TenantID, Name: request.Name, Scope: request.Scope, Priority: request.Priority,
		AllowedModelIDs: request.AllowedModelIDs, PreferredModelIDs: request.PreferredModelIDs,
		AllowedProviders: request.AllowedProviders, AllowedProtocols: request.AllowedProtocols,
		MaximumInputMicros: request.MaximumInputMicros, MaximumOutputMicros: request.MaximumOutputMicros,
	}
}

func normalizeResolveRequest(request model.ResolveRequest) model.ResolveRequest {
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.OrganizationID = strings.TrimSpace(request.OrganizationID)
	request.UserID = strings.TrimSpace(request.UserID)
	request.Role = strings.TrimSpace(request.Role)
	request.WorkspaceID = strings.TrimSpace(request.WorkspaceID)
	request.RequestedModelID = strings.TrimSpace(request.RequestedModelID)
	return request
}

func scopeMatches(scope model.PolicyScope, request model.ResolveRequest) bool {
	return (scope.OrganizationID == "" || scope.OrganizationID == request.OrganizationID) &&
		(scope.UserID == "" || scope.UserID == request.UserID) &&
		(scope.Role == "" || scope.Role == request.Role) &&
		(scope.WorkspaceID == "" || scope.WorkspaceID == request.WorkspaceID)
}

func scopeSpecificity(scope model.PolicyScope) int {
	specificity := 0
	for _, value := range []string{scope.OrganizationID, scope.UserID, scope.Role, scope.WorkspaceID} {
		if value != "" {
			specificity++
		}
	}
	return specificity
}

func capabilitiesMatch(available, required model.Capabilities) bool {
	return (!required.Tools || available.Tools) && (!required.Vision || available.Vision) && (!required.Reasoning || available.Reasoning)
}

func allowedValue(values []string, value string) bool {
	return len(values) == 0 || stringSet(values)[value]
}

func exceedsPrice(policy model.Policy, candidate model.CatalogEntry) bool {
	return (policy.MaximumInputMicros > 0 && candidate.InputMicrosPerMillion > policy.MaximumInputMicros) ||
		(policy.MaximumOutputMicros > 0 && candidate.OutputMicrosPerMillion > policy.MaximumOutputMicros)
}

func normalizeStrings(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			result = append(result, value)
			seen[value] = true
		}
	}
	return result
}

func stringSet(values []string) map[string]bool {
	result := make(map[string]bool, len(values))
	for _, value := range values {
		result[value] = true
	}
	return result
}

func fingerprint(value any) (string, error) {
	content, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(content)
	return hex.EncodeToString(digest[:]), nil
}

func randomID(prefix string) (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return prefix + "_" + base64.RawURLEncoding.EncodeToString(value), nil
}
