package model

import "time"

const ContractVersion = "domainry-model-v1"

type SecretReference struct {
	SecretID string `json:"secret_id"`
}

type Capabilities struct {
	Tools     bool `json:"tools"`
	Vision    bool `json:"vision"`
	Reasoning bool `json:"reasoning"`
}

type CatalogEntry struct {
	ModelID                string           `json:"model_id"`
	TenantID               string           `json:"tenant_id"`
	Key                    string           `json:"key"`
	DisplayName            string           `json:"display_name"`
	Provider               string           `json:"provider"`
	ProviderModel          string           `json:"provider_model"`
	Protocol               string           `json:"protocol"`
	Params                 map[string]any   `json:"params,omitempty"`
	Credential             *SecretReference `json:"credential,omitempty"`
	Capabilities           Capabilities     `json:"capabilities"`
	ContextWindow          int64            `json:"context_window"`
	MaxOutputTokens        int64            `json:"max_output_tokens"`
	InputMicrosPerMillion  int64            `json:"input_micros_per_million"`
	OutputMicrosPerMillion int64            `json:"output_micros_per_million"`
	Status                 string           `json:"status"`
	Version                int64            `json:"version"`
	CreatedAt              time.Time        `json:"created_at"`
	UpdatedAt              time.Time        `json:"updated_at"`
}

type ModelWriteRequest struct {
	TenantID               string         `json:"tenant_id"`
	Key                    string         `json:"key"`
	DisplayName            string         `json:"display_name"`
	Provider               string         `json:"provider"`
	ProviderModel          string         `json:"provider_model"`
	Protocol               string         `json:"protocol"`
	Params                 map[string]any `json:"params,omitempty"`
	CredentialSecretID     string         `json:"credential_secret_id,omitempty"`
	Capabilities           Capabilities   `json:"capabilities"`
	ContextWindow          int64          `json:"context_window"`
	MaxOutputTokens        int64          `json:"max_output_tokens"`
	InputMicrosPerMillion  int64          `json:"input_micros_per_million"`
	OutputMicrosPerMillion int64          `json:"output_micros_per_million"`
	ExpectedVersion        int64          `json:"expected_version,omitempty"`
}

type ModelStatusRequest struct {
	TenantID        string `json:"tenant_id"`
	Status          string `json:"status"`
	ExpectedVersion int64  `json:"expected_version"`
}

type PolicyScope struct {
	OrganizationID string `json:"organization_id,omitempty"`
	UserID         string `json:"user_id,omitempty"`
	Role           string `json:"role,omitempty"`
	WorkspaceID    string `json:"workspace_id,omitempty"`
}

type Policy struct {
	PolicyID            string      `json:"policy_id"`
	TenantID            string      `json:"tenant_id"`
	Name                string      `json:"name"`
	Scope               PolicyScope `json:"scope"`
	Priority            int         `json:"priority"`
	AllowedModelIDs     []string    `json:"allowed_model_ids"`
	PreferredModelIDs   []string    `json:"preferred_model_ids,omitempty"`
	AllowedProviders    []string    `json:"allowed_providers,omitempty"`
	AllowedProtocols    []string    `json:"allowed_protocols,omitempty"`
	MaximumInputMicros  int64       `json:"maximum_input_micros_per_million,omitempty"`
	MaximumOutputMicros int64       `json:"maximum_output_micros_per_million,omitempty"`
	Status              string      `json:"status"`
	Version             int64       `json:"version"`
	CreatedAt           time.Time   `json:"created_at"`
	UpdatedAt           time.Time   `json:"updated_at"`
}

type PolicyWriteRequest struct {
	TenantID            string      `json:"tenant_id"`
	Name                string      `json:"name"`
	Scope               PolicyScope `json:"scope"`
	Priority            int         `json:"priority"`
	AllowedModelIDs     []string    `json:"allowed_model_ids"`
	PreferredModelIDs   []string    `json:"preferred_model_ids,omitempty"`
	AllowedProviders    []string    `json:"allowed_providers,omitempty"`
	AllowedProtocols    []string    `json:"allowed_protocols,omitempty"`
	MaximumInputMicros  int64       `json:"maximum_input_micros_per_million,omitempty"`
	MaximumOutputMicros int64       `json:"maximum_output_micros_per_million,omitempty"`
	ExpectedVersion     int64       `json:"expected_version,omitempty"`
}

type ResolveRequest struct {
	TenantID             string       `json:"tenant_id"`
	OrganizationID       string       `json:"organization_id,omitempty"`
	UserID               string       `json:"user_id,omitempty"`
	Role                 string       `json:"role,omitempty"`
	WorkspaceID          string       `json:"workspace_id,omitempty"`
	RequestedModelID     string       `json:"requested_model_id,omitempty"`
	RequiredCapabilities Capabilities `json:"required_capabilities"`
}

type RouteDecision struct {
	Decision      string        `json:"decision"`
	Reason        string        `json:"reason"`
	PolicyID      string        `json:"policy_id,omitempty"`
	PolicyVersion int64         `json:"policy_version,omitempty"`
	RouteRevision string        `json:"route_revision"`
	Model         *CatalogEntry `json:"model,omitempty"`
}

type CatalogPage struct {
	Items []CatalogEntry `json:"items"`
	Total int            `json:"total"`
}

type PolicyPage struct {
	Items []Policy `json:"items"`
	Total int      `json:"total"`
}
