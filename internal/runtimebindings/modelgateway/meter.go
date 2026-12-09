package modelgateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

type Meter struct{}

func (Meter) BindModel(
	protocol domain.Protocol,
	providerPath string,
	body []byte,
	routeKey string,
	upstreamModel string,
) ([]byte, error) {
	if expectedPath(protocol) != providerPath || !domain.ValidConfigurationIdentifier(routeKey) ||
		!domain.ValidProviderModelIdentifier(upstreamModel) {
		return nil, domain.ErrInvalidRequest
	}
	fields, err := topLevelFields(body)
	if err != nil {
		return nil, domain.ErrInvalidRequest
	}
	var requestedModel string
	if err := json.Unmarshal(fields["model"], &requestedModel); err != nil || strings.TrimSpace(requestedModel) != routeKey {
		return nil, domain.ErrInvalidRequest
	}
	encodedModel, err := json.Marshal(upstreamModel)
	if err != nil {
		return nil, domain.ErrInvalidRequest
	}
	fields["model"] = encodedModel
	bound, err := json.Marshal(fields)
	if err != nil || len(bound) == 0 || len(bound) > int(domain.MaximumRequestBytes) {
		clear(bound)
		return nil, domain.ErrInvalidRequest
	}
	return bound, nil
}

func (Meter) Inspect(protocol domain.Protocol, providerPath string, body []byte) (domain.RequestFacts, error) {
	if expectedPath(protocol) != providerPath {
		return domain.RequestFacts{}, domain.ErrInvalidRequest
	}
	fields, err := topLevelFields(body)
	if err != nil {
		return domain.RequestFacts{}, domain.ErrInvalidRequest
	}
	var model string
	if err := json.Unmarshal(fields["model"], &model); err != nil || strings.TrimSpace(model) == "" {
		return domain.RequestFacts{}, domain.ErrInvalidRequest
	}
	maximumField := ""
	switch protocol {
	case domain.ProtocolOpenAIResponses:
		maximumField = "max_output_tokens"
	case domain.ProtocolOpenAIChat:
		_, completionPresent := fields["max_completion_tokens"]
		_, legacyPresent := fields["max_tokens"]
		if completionPresent == legacyPresent {
			return domain.RequestFacts{}, domain.ErrInvalidRequest
		}
		if completionPresent {
			maximumField = "max_completion_tokens"
		} else {
			maximumField = "max_tokens"
		}
	case domain.ProtocolAnthropic:
		maximumField = "max_tokens"
	default:
		return domain.RequestFacts{}, domain.ErrInvalidRequest
	}
	var maximum int64
	if err := json.Unmarshal(fields[maximumField], &maximum); err != nil || maximum <= 0 {
		return domain.RequestFacts{}, domain.ErrInvalidRequest
	}
	streaming := false
	if raw, present := fields["stream"]; present {
		if err := json.Unmarshal(raw, &streaming); err != nil {
			return domain.RequestFacts{}, domain.ErrInvalidRequest
		}
	}
	if streaming && protocol == domain.ProtocolOpenAIChat && !chatStreamingUsageEnabled(fields["stream_options"]) {
		return domain.RequestFacts{}, domain.ErrInvalidRequest
	}
	contexts, err := inspectContexts(protocol, fields)
	if err != nil {
		return domain.RequestFacts{}, domain.ErrInvalidRequest
	}
	return domain.RequestFacts{Model: strings.TrimSpace(model), RequestedTokens: maximum, Streaming: streaming, Contexts: contexts}, nil
}

func inspectContexts(protocol domain.Protocol, fields map[string]json.RawMessage) ([]domain.ContextCandidate, error) {
	var contexts []string
	switch protocol {
	case domain.ProtocolOpenAIChat:
		messages, err := rawArray(fields["messages"])
		if err != nil {
			return nil, err
		}
		for _, message := range messages {
			object, err := topLevelFields(message)
			if err != nil {
				return nil, err
			}
			var role string
			if json.Unmarshal(object["role"], &role) != nil {
				return nil, errors.New("message role is invalid")
			}
			switch role {
			case "tool", "function":
				text, err := textContent(object["content"])
				if err != nil {
					return nil, err
				}
				contexts = append(contexts, text)
			case "user":
				unadmitted, err := containsUnadmittedUserContent(object["content"])
				if err != nil {
					return nil, err
				}
				if unadmitted {
					return nil, errors.New("unadmitted user content")
				}
			case "system", "developer", "assistant":
			default:
				return nil, errors.New("unsupported chat message role")
			}
		}
	case domain.ProtocolOpenAIResponses:
		if _, stringInput := stringValue(fields["input"]); stringInput {
			break
		}
		items, err := rawArray(fields["input"])
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			object, err := topLevelFields(item)
			if err != nil {
				return nil, err
			}
			var kind string
			if json.Unmarshal(object["type"], &kind) != nil {
				return nil, errors.New("response input type is invalid")
			}
			switch kind {
			case "function_call_output":
				text, err := textContent(object["output"])
				if err != nil {
					return nil, err
				}
				contexts = append(contexts, text)
			case "message":
				var role string
				if json.Unmarshal(object["role"], &role) != nil {
					return nil, errors.New("response message role is invalid")
				}
				switch role {
				case "user", "system", "developer":
					unadmitted, err := containsUnadmittedUserContent(object["content"])
					if err != nil {
						return nil, err
					}
					if unadmitted {
						return nil, errors.New("unadmitted user content")
					}
				case "assistant":
				default:
					return nil, errors.New("unsupported response message role")
				}
			case "function_call", "reasoning":
			default:
				return nil, errors.New("unsupported response input item")
			}
		}
	case domain.ProtocolAnthropic:
		messages, err := rawArray(fields["messages"])
		if err != nil {
			return nil, err
		}
		for _, message := range messages {
			object, err := topLevelFields(message)
			if err != nil {
				return nil, err
			}
			var role string
			if json.Unmarshal(object["role"], &role) != nil || role != "user" && role != "assistant" {
				return nil, errors.New("anthropic message role is invalid")
			}
			blocks, err := rawArray(object["content"])
			if err != nil {
				if _, ok := stringValue(object["content"]); ok {
					continue
				}
				return nil, err
			}
			for _, block := range blocks {
				value, err := topLevelFields(block)
				if err != nil {
					return nil, err
				}
				var kind string
				if json.Unmarshal(value["type"], &kind) != nil {
					return nil, errors.New("anthropic content type is invalid")
				}
				switch kind {
				case "tool_result":
					if role != "user" {
						return nil, errors.New("anthropic tool result role is invalid")
					}
					text, err := textContent(value["content"])
					if err != nil {
						return nil, err
					}
					contexts = append(contexts, text)
				case "image", "document":
					return nil, errors.New("unadmitted binary attachment")
				case "text":
				case "tool_use", "thinking", "redacted_thinking":
					if role != "assistant" {
						return nil, errors.New("unadmitted anthropic content")
					}
				default:
					return nil, errors.New("unsupported anthropic content")
				}
			}
		}
	default:
		return nil, errors.New("unsupported protocol")
	}
	if len(contexts) > 64 {
		return nil, errors.New("too many context items")
	}
	result := make([]domain.ContextCandidate, 0, len(contexts))
	for index, content := range contexts {
		if strings.TrimSpace(content) == "" || len(content) > 1<<20 {
			return nil, errors.New("context content is invalid")
		}
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
		candidate := domain.ContextCandidate{
			ContextID: fmt.Sprintf("context-%03d-%s", index, digest[:16]),
			Source:    domain.ContextToolResult, MediaType: "text/plain", Content: content, Digest: digest,
		}
		if candidate.Validate() != nil {
			return nil, errors.New("context candidate is invalid")
		}
		result = append(result, candidate)
	}
	return result, nil
}

func rawArray(raw json.RawMessage) ([]json.RawMessage, error) {
	var values []json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &values) != nil {
		return nil, errors.New("request array is invalid")
	}
	return values, nil
}

func stringValue(raw json.RawMessage) (string, bool) {
	var value string
	return value, len(raw) != 0 && json.Unmarshal(raw, &value) == nil
}

func textContent(raw json.RawMessage) (string, error) {
	if value, ok := stringValue(raw); ok {
		return value, nil
	}
	blocks, err := rawArray(raw)
	if err != nil {
		return "", err
	}
	var result strings.Builder
	for _, block := range blocks {
		object, err := topLevelFields(block)
		if err != nil {
			return "", err
		}
		var kind string
		if json.Unmarshal(object["type"], &kind) != nil || kind != "text" {
			return "", errors.New("non-text tool result is unsupported")
		}
		text, ok := stringValue(object["text"])
		if !ok {
			return "", errors.New("tool result text is invalid")
		}
		result.WriteString(text)
	}
	return result.String(), nil
}

func containsUnadmittedUserContent(raw json.RawMessage) (bool, error) {
	if _, ok := stringValue(raw); ok {
		return false, nil
	}
	blocks, err := rawArray(raw)
	if err != nil {
		return false, err
	}
	for _, block := range blocks {
		object, err := topLevelFields(block)
		if err != nil {
			return false, err
		}
		var kind string
		if json.Unmarshal(object["type"], &kind) != nil {
			return false, errors.New("content type is invalid")
		}
		if kind != "text" && kind != "input_text" {
			return true, nil
		}
	}
	return false, nil
}

func chatStreamingUsageEnabled(raw json.RawMessage) bool {
	fields, err := topLevelFields(raw)
	if err != nil {
		return false
	}
	var enabled bool
	return json.Unmarshal(fields["include_usage"], &enabled) == nil && enabled
}

func topLevelFields(body []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errors.New("request body must be an object")
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, ok := token.(string)
		if !ok || name == "" {
			return nil, errors.New("request field name is invalid")
		}
		if _, duplicate := fields[name]; duplicate {
			return nil, errors.New("request contains duplicate fields")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		fields[name] = value
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return nil, errors.New("request body is incomplete")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("request body has trailing data")
	}
	return fields, nil
}

func expectedPath(protocol domain.Protocol) string {
	switch protocol {
	case domain.ProtocolOpenAIResponses:
		return "/v1/responses"
	case domain.ProtocolOpenAIChat:
		return "/v1/chat/completions"
	case domain.ProtocolAnthropic:
		return "/v1/messages"
	default:
		return ""
	}
}
