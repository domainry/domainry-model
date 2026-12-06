package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	endpoint string
	token    string
	http     *http.Client
}

func NewClient(endpoint, token string, client *http.Client) (*Client, error) {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || strings.TrimSpace(token) == "" {
		return nil, errors.New("model client endpoint and token are required")
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &Client{endpoint: strings.TrimRight(parsed.String(), "/"), token: token, http: client}, nil
}

func (c *Client) ListModels(ctx context.Context, tenantID string) (CatalogPage, error) {
	var page CatalogPage
	err := c.request(ctx, http.MethodGet, "/v1/models?tenant_id="+url.QueryEscape(tenantID), nil, "", &page)
	return page, err
}

func (c *Client) CreateModel(ctx context.Context, input ModelWriteRequest, idempotencyKey string) (CatalogEntry, error) {
	var entry CatalogEntry
	err := c.request(ctx, http.MethodPost, "/v1/models", input, idempotencyKey, &entry)
	return entry, err
}

func (c *Client) UpdateModel(ctx context.Context, modelID string, input ModelWriteRequest, idempotencyKey string) (CatalogEntry, error) {
	var entry CatalogEntry
	err := c.request(ctx, http.MethodPut, "/v1/models/"+url.PathEscape(modelID), input, idempotencyKey, &entry)
	return entry, err
}

func (c *Client) ListPolicies(ctx context.Context, tenantID string) (PolicyPage, error) {
	var page PolicyPage
	err := c.request(ctx, http.MethodGet, "/v1/model-policies?tenant_id="+url.QueryEscape(tenantID), nil, "", &page)
	return page, err
}

func (c *Client) CreatePolicy(ctx context.Context, input PolicyWriteRequest, idempotencyKey string) (Policy, error) {
	var policy Policy
	err := c.request(ctx, http.MethodPost, "/v1/model-policies", input, idempotencyKey, &policy)
	return policy, err
}

func (c *Client) Resolve(ctx context.Context, input ResolveRequest) (RouteDecision, error) {
	var decision RouteDecision
	err := c.request(ctx, http.MethodPost, "/v1/model-routes/resolve", input, "", &decision)
	return decision, err
}

func (c *Client) request(ctx context.Context, method, path string, input any, idempotencyKey string, output any) error {
	var body io.Reader
	if input != nil {
		content, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(content)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, body)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Accept", "application/json")
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if strings.TrimSpace(idempotencyKey) != "" {
		request.Header.Set("Idempotency-Key", strings.TrimSpace(idempotencyKey))
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		failure, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return fmt.Errorf("model service returned %d: %s", response.StatusCode, strings.TrimSpace(string(failure)))
	}
	return json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(output)
}
