package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/domainry/domainry-model/internal/persistence"
	"github.com/domainry/domainry-model/internal/service"
	"github.com/domainry/domainry-model/internal/serviceauth"
	model "github.com/domainry/domainry-model/sdk"
)

type Handler struct {
	service *service.Service
	auth    *serviceauth.Registry
	ready   func(context.Context) error
	mux     *http.ServeMux
}

func New(app *service.Service, auth *serviceauth.Registry, ready func(context.Context) error) http.Handler {
	handler := &Handler{service: app, auth: auth, ready: ready, mux: http.NewServeMux()}
	handler.mux.HandleFunc("GET /live", handler.live)
	handler.mux.HandleFunc("GET /ready", handler.readiness)
	handler.mux.HandleFunc("GET /v1/models", handler.authorize(serviceauth.OperationRead, handler.listModels))
	handler.mux.HandleFunc("POST /v1/models", handler.authorize(serviceauth.OperationWrite, handler.createModel))
	handler.mux.HandleFunc("PUT /v1/models/{modelID}", handler.authorize(serviceauth.OperationWrite, handler.updateModel))
	handler.mux.HandleFunc("POST /v1/models/{modelID}/status", handler.authorize(serviceauth.OperationWrite, handler.setModelStatus))
	handler.mux.HandleFunc("GET /v1/model-policies", handler.authorize(serviceauth.OperationRead, handler.listPolicies))
	handler.mux.HandleFunc("POST /v1/model-policies", handler.authorize(serviceauth.OperationWrite, handler.createPolicy))
	handler.mux.HandleFunc("PUT /v1/model-policies/{policyID}", handler.authorize(serviceauth.OperationWrite, handler.updatePolicy))
	handler.mux.HandleFunc("POST /v1/model-policies/{policyID}/status", handler.authorize(serviceauth.OperationWrite, handler.setPolicyStatus))
	handler.mux.HandleFunc("POST /v1/model-routes/resolve", handler.authorize(serviceauth.OperationResolve, handler.resolve))
	return handler
}

func (h *Handler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	h.mux.ServeHTTP(response, request)
}

func (h *Handler) live(response http.ResponseWriter, _ *http.Request) {
	writeJSON(response, http.StatusOK, map[string]string{"status": "live", "contract": model.ContractVersion})
}

func (h *Handler) readiness(response http.ResponseWriter, request *http.Request) {
	if h.ready == nil || h.ready(request.Context()) != nil {
		writeError(response, http.StatusServiceUnavailable, "not_ready")
		return
	}
	writeJSON(response, http.StatusOK, map[string]string{"status": "ready", "contract": model.ContractVersion})
}

func (h *Handler) listModels(response http.ResponseWriter, request *http.Request, _ serviceauth.Principal) {
	page, err := h.service.ListModels(request.Context(), request.URL.Query().Get("tenant_id"))
	writeResult(response, http.StatusOK, page, false, err)
}

func (h *Handler) createModel(response http.ResponseWriter, request *http.Request, principal serviceauth.Principal) {
	var input model.ModelWriteRequest
	if !decode(response, request, &input) {
		return
	}
	entry, replayed, err := h.service.CreateModel(request.Context(), input, request.Header.Get("Idempotency-Key"), principal.CallerID)
	writeResult(response, http.StatusCreated, entry, replayed, err)
}

func (h *Handler) updateModel(response http.ResponseWriter, request *http.Request, principal serviceauth.Principal) {
	var input model.ModelWriteRequest
	if !decode(response, request, &input) {
		return
	}
	entry, replayed, err := h.service.UpdateModel(request.Context(), request.PathValue("modelID"), input, request.Header.Get("Idempotency-Key"), principal.CallerID)
	writeResult(response, http.StatusOK, entry, replayed, err)
}

func (h *Handler) setModelStatus(response http.ResponseWriter, request *http.Request, principal serviceauth.Principal) {
	var input model.ModelStatusRequest
	if !decode(response, request, &input) {
		return
	}
	entry, replayed, err := h.service.SetModelStatus(request.Context(), request.PathValue("modelID"), input, request.Header.Get("Idempotency-Key"), principal.CallerID)
	writeResult(response, http.StatusOK, entry, replayed, err)
}

func (h *Handler) listPolicies(response http.ResponseWriter, request *http.Request, _ serviceauth.Principal) {
	page, err := h.service.ListPolicies(request.Context(), request.URL.Query().Get("tenant_id"))
	writeResult(response, http.StatusOK, page, false, err)
}

func (h *Handler) createPolicy(response http.ResponseWriter, request *http.Request, principal serviceauth.Principal) {
	var input model.PolicyWriteRequest
	if !decode(response, request, &input) {
		return
	}
	policy, replayed, err := h.service.CreatePolicy(request.Context(), input, request.Header.Get("Idempotency-Key"), principal.CallerID)
	writeResult(response, http.StatusCreated, policy, replayed, err)
}

func (h *Handler) updatePolicy(response http.ResponseWriter, request *http.Request, principal serviceauth.Principal) {
	var input model.PolicyWriteRequest
	if !decode(response, request, &input) {
		return
	}
	policy, replayed, err := h.service.UpdatePolicy(request.Context(), request.PathValue("policyID"), input, request.Header.Get("Idempotency-Key"), principal.CallerID)
	writeResult(response, http.StatusOK, policy, replayed, err)
}

func (h *Handler) setPolicyStatus(response http.ResponseWriter, request *http.Request, principal serviceauth.Principal) {
	var input model.ModelStatusRequest
	if !decode(response, request, &input) {
		return
	}
	policy, replayed, err := h.service.SetPolicyStatus(request.Context(), request.PathValue("policyID"), input, request.Header.Get("Idempotency-Key"), principal.CallerID)
	writeResult(response, http.StatusOK, policy, replayed, err)
}

func (h *Handler) resolve(response http.ResponseWriter, request *http.Request, principal serviceauth.Principal) {
	var input model.ResolveRequest
	if !decode(response, request, &input) {
		return
	}
	decision, err := h.service.Resolve(request.Context(), input, principal.CallerID)
	writeResult(response, http.StatusOK, decision, false, err)
}

type authorizedHandler func(http.ResponseWriter, *http.Request, serviceauth.Principal)

func (h *Handler) authorize(operation serviceauth.Operation, next authorizedHandler) http.HandlerFunc {
	return func(response http.ResponseWriter, request *http.Request) {
		token := strings.TrimSpace(strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
		principal, ok := h.auth.Authenticate(token, operation)
		if !ok {
			response.Header().Set("WWW-Authenticate", "Bearer")
			writeError(response, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(response, request, principal)
	}
}

func decode(response http.ResponseWriter, request *http.Request, target any) bool {
	decoder := json.NewDecoder(io.LimitReader(request.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(response, http.StatusBadRequest, "invalid_json")
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(response, http.StatusBadRequest, "invalid_json")
		return false
	}
	return true
}

func writeResult(response http.ResponseWriter, status int, value any, replayed bool, err error) {
	if err != nil {
		writeServiceError(response, err)
		return
	}
	if replayed {
		response.Header().Set("Idempotency-Replayed", "true")
	}
	writeJSON(response, status, value)
}

func writeServiceError(response http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, service.ErrInvalid):
		writeError(response, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, persistence.ErrNotFound):
		writeError(response, http.StatusNotFound, "not_found")
	case errors.Is(err, persistence.ErrConflict):
		writeError(response, http.StatusConflict, "conflict")
	default:
		writeError(response, http.StatusInternalServerError, "internal_error")
	}
}

func writeError(response http.ResponseWriter, status int, code string) {
	writeJSON(response, status, map[string]string{"error": code})
}

func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}
