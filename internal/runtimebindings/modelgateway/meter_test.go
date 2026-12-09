package modelgateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestMeterBindsOnlyRouteOwnedModelSelector(t *testing.T) {
	original := []byte(`{"model":"primary","max_output_tokens":128,"input":"private prompt","tools":[{"name":"shell"}]}`)
	bound, err := (Meter{}).BindModel(
		domain.ProtocolOpenAIResponses,
		"/v1/responses",
		original,
		"primary",
		"gpt-5",
	)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(original, []byte("gpt-5")) || !bytes.Contains(bound, []byte(`"model":"gpt-5"`)) ||
		!bytes.Contains(bound, []byte("private prompt")) || !bytes.Contains(bound, []byte("shell")) {
		t.Fatalf("original=%s bound=%s", original, bound)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(bound, &decoded); err != nil || len(decoded) != 4 {
		t.Fatalf("bound payload=%s error=%v", bound, err)
	}
	if _, err := (Meter{}).BindModel(
		domain.ProtocolOpenAIResponses,
		"/v1/responses",
		[]byte(`{"model":"gpt-5","max_output_tokens":128}`),
		"primary",
		"gpt-5",
	); !errors.Is(err, domain.ErrInvalidRequest) {
		t.Fatalf("upstream model selector accepted from Runtime: %v", err)
	}
}

func TestMeterInspectsSupportedProtocolsWithoutRewritingBody(t *testing.T) {
	fixtures := []struct {
		name     string
		protocol domain.Protocol
		path     string
		body     string
		maximum  int64
	}{
		{name: "responses", protocol: domain.ProtocolOpenAIResponses, path: "/v1/responses", body: `{"model":"gpt-5","max_output_tokens":128,"input":"private"}`, maximum: 128},
		{name: "chat", protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions", body: `{"model":"gpt-5","max_completion_tokens":256,"messages":[]}`, maximum: 256},
		{name: "chat legacy", protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions", body: `{"model":"gpt-5","max_tokens":64,"messages":[]}`, maximum: 64},
		{name: "anthropic", protocol: domain.ProtocolAnthropic, path: "/v1/messages", body: `{"model":"claude","max_tokens":512,"messages":[]}`, maximum: 512},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			facts, err := (Meter{}).Inspect(fixture.protocol, fixture.path, []byte(fixture.body))
			if err != nil {
				t.Fatalf("Inspect() error = %v", err)
			}
			if facts.RequestedTokens != fixture.maximum || facts.Model == "" {
				t.Fatalf("facts = %#v", facts)
			}
		})
	}
}

func TestMeterRejectsAmbiguousOrUntrustedRequestFacts(t *testing.T) {
	fixtures := []struct {
		name     string
		protocol domain.Protocol
		path     string
		body     string
	}{
		{name: "duplicate model", protocol: domain.ProtocolOpenAIResponses, path: "/v1/responses", body: `{"model":"allowed","model":"other","max_output_tokens":128}`},
		{name: "duplicate maximum", protocol: domain.ProtocolOpenAIResponses, path: "/v1/responses", body: `{"model":"allowed","max_output_tokens":128,"max_output_tokens":4096}`},
		{name: "fractional maximum", protocol: domain.ProtocolOpenAIResponses, path: "/v1/responses", body: `{"model":"allowed","max_output_tokens":1.5}`},
		{name: "two chat maximums", protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions", body: `{"model":"allowed","max_tokens":128,"max_completion_tokens":128}`},
		{name: "wrong path", protocol: domain.ProtocolAnthropic, path: "/v1/responses", body: `{"model":"allowed","max_tokens":128}`},
		{name: "trailing json", protocol: domain.ProtocolAnthropic, path: "/v1/messages", body: `{"model":"allowed","max_tokens":128}{}`},
		{name: "non boolean stream", protocol: domain.ProtocolAnthropic, path: "/v1/messages", body: `{"model":"allowed","max_tokens":128,"stream":"yes"}`},
		{name: "chat streaming without usage", protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions", body: `{"model":"allowed","max_tokens":128,"stream":true}`},
		{name: "chat streaming usage disabled", protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions", body: `{"model":"allowed","max_tokens":128,"stream":true,"stream_options":{"include_usage":false}}`},
		{name: "chat streaming duplicate usage option", protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions", body: `{"model":"allowed","max_tokens":128,"stream":true,"stream_options":{"include_usage":true,"include_usage":true}}`},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			_, err := (Meter{}).Inspect(fixture.protocol, fixture.path, []byte(fixture.body))
			if !errors.Is(err, domain.ErrInvalidRequest) {
				t.Fatalf("Inspect() error = %v", err)
			}
		})
	}
}

func TestMeterReportsStreamingWithoutRewritingBody(t *testing.T) {
	fixtures := []struct {
		protocol domain.Protocol
		path     string
		body     string
	}{
		{protocol: domain.ProtocolOpenAIResponses, path: "/v1/responses", body: `{"model":"gpt-5","max_output_tokens":128,"stream":true,"input":"private"}`},
		{protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions", body: `{"model":"gpt-5","max_tokens":128,"stream":true,"stream_options":{"include_usage":true},"messages":[]}`},
		{protocol: domain.ProtocolAnthropic, path: "/v1/messages", body: `{"model":"claude","max_tokens":128,"stream":true,"messages":[]}`},
	}
	for _, fixture := range fixtures {
		facts, err := (Meter{}).Inspect(fixture.protocol, fixture.path, []byte(fixture.body))
		if err != nil {
			t.Fatalf("Inspect() error = %v", err)
		}
		if !facts.Streaming {
			t.Fatalf("Streaming = false for %s", fixture.protocol)
		}
	}
}

func TestMeterExtractsEverySupportedTextToolResultForGuardAdmission(t *testing.T) {
	fixtures := []struct {
		name     string
		protocol domain.Protocol
		path     string
		body     string
		content  string
	}{
		{
			name: "openai chat", protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions",
			body:    `{"model":"primary","max_completion_tokens":64,"messages":[{"role":"tool","tool_call_id":"call-1","content":"untrusted chat tool result"}]}`,
			content: "untrusted chat tool result",
		},
		{
			name: "openai chat legacy function", protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions",
			body:    `{"model":"primary","max_completion_tokens":64,"messages":[{"role":"function","name":"legacy","content":"untrusted legacy function result"}]}`,
			content: "untrusted legacy function result",
		},
		{
			name: "openai responses", protocol: domain.ProtocolOpenAIResponses, path: "/v1/responses",
			body:    `{"model":"primary","max_output_tokens":64,"input":[{"type":"function_call_output","call_id":"call-1","output":"untrusted response tool result"}]}`,
			content: "untrusted response tool result",
		},
		{
			name: "anthropic", protocol: domain.ProtocolAnthropic, path: "/v1/messages",
			body:    `{"model":"primary","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool-1","content":"untrusted anthropic tool result"}]}]}`,
			content: "untrusted anthropic tool result",
		},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			facts, err := (Meter{}).Inspect(fixture.protocol, fixture.path, []byte(fixture.body))
			if err != nil {
				t.Fatalf("Inspect() error=%v", err)
			}
			if len(facts.Contexts) != 1 {
				t.Fatalf("contexts=%#v", facts.Contexts)
			}
			candidate := facts.Contexts[0]
			if candidate.Source != domain.ContextToolResult || candidate.MediaType != "text/plain" || candidate.Content != fixture.content ||
				candidate.ContextID == "" || len(candidate.Digest) != 64 || candidate.Validate() != nil {
				t.Fatalf("candidate=%#v", candidate)
			}
		})
	}
}

func TestMeterRejectsBinaryOrMultimodalContextWithoutCallingGuard(t *testing.T) {
	fixtures := []struct {
		name     string
		protocol domain.Protocol
		path     string
		body     string
	}{
		{
			name: "chat image", protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions",
			body: `{"model":"primary","max_completion_tokens":64,"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://attacker.example/image.png"}}]}]}`,
		},
		{
			name: "responses image", protocol: domain.ProtocolOpenAIResponses, path: "/v1/responses",
			body: `{"model":"primary","max_output_tokens":64,"input":[{"type":"message","role":"user","content":[{"type":"input_image","image_url":"https://attacker.example/image.png"}]}]}`,
		},
		{
			name: "anthropic document", protocol: domain.ProtocolAnthropic, path: "/v1/messages",
			body: `{"model":"primary","max_tokens":64,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"sensitive"}}]}]}`,
		},
		{
			name: "unknown responses tool output", protocol: domain.ProtocolOpenAIResponses, path: "/v1/responses",
			body: `{"model":"primary","max_output_tokens":64,"input":[{"type":"future_tool_call_output","output":"untrusted"}]}`,
		},
		{
			name: "unknown anthropic tool result", protocol: domain.ProtocolAnthropic, path: "/v1/messages",
			body: `{"model":"primary","max_tokens":64,"messages":[{"role":"user","content":[{"type":"future_tool_result","content":"untrusted"}]}]}`,
		},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			if _, err := (Meter{}).Inspect(fixture.protocol, fixture.path, []byte(fixture.body)); !errors.Is(err, domain.ErrInvalidRequest) {
				t.Fatalf("Inspect() error=%v", err)
			}
		})
	}
}
