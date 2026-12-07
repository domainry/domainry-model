package service

import (
	"testing"

	model "github.com/domainry/domainry-model/sdk"
)

func TestModelCredentialIsOptional(t *testing.T) {
	request := model.ModelWriteRequest{
		TenantID:               "tenant-1",
		Key:                    "gpt-5",
		DisplayName:            "GPT-5",
		Provider:               "openai",
		ProviderModel:          "gpt-5",
		Protocol:               "openai",
		ContextWindow:          128000,
		MaxOutputTokens:        8192,
		InputMicrosPerMillion:  0,
		OutputMicrosPerMillion: 0,
	}

	if err := validateModelRequest(request, false); err != nil {
		t.Fatalf("credential-free model should be valid: %v", err)
	}
	if entry := modelFromRequest(request); entry.Credential != nil {
		t.Fatalf("credential-free model unexpectedly has a credential: %#v", entry.Credential)
	}

	request.CredentialSecretID = "secret-1"
	entry := modelFromRequest(request)
	if entry.Credential == nil || entry.Credential.SecretID != "secret-1" {
		t.Fatalf("credential reference was not retained: %#v", entry.Credential)
	}
}
