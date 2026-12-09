package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthOnlyHandlerDoesNotExposeLegacyBusinessRoutes(t *testing.T) {
	handler := NewHealth(func(context.Context) error { return nil })

	for _, path := range []string{"/v1/models", "/v1/model-policies", "/v1/model-routes/resolve", "/api/llm/routes/primary/v1/responses"} {
		request := httptest.NewRequest(http.MethodPost, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d", path, response.Code)
		}
		if response.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("%s unexpectedly enabled CORS", path)
		}
		if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s security headers = %v", path, response.Header())
		}
	}
}
