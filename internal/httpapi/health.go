package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
)

const healthContractVersion = "praxis-llm-gateway-v1"

func NewHealth(ready func(context.Context) error) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /live", func(response http.ResponseWriter, _ *http.Request) {
		writeHealth(response, http.StatusOK, map[string]string{"status": "live", "contract": healthContractVersion})
	})
	mux.HandleFunc("GET /ready", func(response http.ResponseWriter, request *http.Request) {
		if ready == nil || ready(request.Context()) != nil {
			writeHealth(response, http.StatusServiceUnavailable, map[string]string{"error": "not_ready"})
			return
		}
		writeHealth(response, http.StatusOK, map[string]string{"status": "ready", "contract": healthContractVersion})
	})
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Cache-Control", "no-store")
		response.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		response.Header().Set("Referrer-Policy", "no-referrer")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(response, request)
	})
}

func writeHealth(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}
