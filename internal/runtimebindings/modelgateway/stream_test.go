package modelgateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

func TestTransportStreamsRawSSEAndCapturesTerminalUsage(t *testing.T) {
	fixtures := []struct {
		name     string
		protocol domain.Protocol
		path     string
		stream   string
		usage    []int64
	}{
		{
			name: "openai responses", protocol: domain.ProtocolOpenAIResponses, path: "/v1/responses",
			stream: "event: response.output_text.delta\n" +
				"data: {\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}\n\n" +
				"event: response.completed\n" +
				"data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":7,\"input_tokens_details\":{\"cached_tokens\":3,\"cache_write_tokens\":2}}}}\n\n",
			usage: []int64{11, 7, 3, 2},
		},
		{
			name: "openai chat", protocol: domain.ProtocolOpenAIChat, path: "/v1/chat/completions",
			stream: "data: {\"id\":\"chat-1\",\"choices\":[{\"delta\":{\"content\":\"hello\"}}],\"usage\":null}\n\n" +
				"data: {\"id\":\"chat-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":13,\"completion_tokens\":5,\"prompt_tokens_details\":{\"cached_tokens\":2}}}\n\n" +
				"data: [DONE]\n\n",
			usage: []int64{13, 5, 2, 0},
		},
		{
			name: "anthropic", protocol: domain.ProtocolAnthropic, path: "/v1/messages",
			stream: "event: message_start\n" +
				"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":17,\"output_tokens\":1,\"cache_read_input_tokens\":4,\"cache_creation_input_tokens\":6}}}\n\n" +
				"event: content_block_delta\n" +
				"data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n" +
				"event: message_delta\n" +
				"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":9}}\n\n" +
				"event: message_stop\n" +
				"data: {\"type\":\"message_stop\"}\n\n",
			usage: []int64{17, 9, 4, 6},
		},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			var observed *http.Request
			client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
				observed = request.Clone(request.Context())
				observed.Header = request.Header.Clone()
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"text/event-stream; charset=utf-8"}, "X-Request-Id": {"provider-stream-1"}},
					Body:       io.NopCloser(strings.NewReader(fixture.stream)),
				}, nil
			})}
			transport := &Transport{client: client, maximumBodyBytes: maximumProviderResponseBytes}
			credential, _ := domain.NewSecretValue([]byte("provider-secret-token"))
			defer credential.Destroy()
			sink := &recordingStreamSink{}
			request := providerRequest(credential)
			request.Protocol = fixture.protocol
			request.ProviderPath = fixture.path
			request.Streaming = true
			result, err := transport.Forward(t.Context(), request, sink)
			if err != nil {
				t.Fatalf("Forward() error=%v", err)
			}
			if observed.Header.Get("Accept") != "text/event-stream" || !sink.opened || sink.metadata.ProviderReference != "provider-stream-1" || string(sink.body) != fixture.stream {
				t.Fatalf("observed=%#v sink=%#v", observed.Header, sink)
			}
			if !result.Streaming || !result.StreamStarted || !result.StreamCompleted || !result.UsageTrusted || result.UsageSource != "provider_response" || len(result.Body) != 0 {
				t.Fatalf("result=%#v", result)
			}
			usage := []int64{result.InputTokens, result.OutputTokens, result.CacheReadTokens, result.CacheCreationTokens}
			if !reflect.DeepEqual(usage, fixture.usage) {
				t.Fatalf("usage=%v want=%v", usage, fixture.usage)
			}
		})
	}
}

func TestTransportRecordsMissingTerminalEventAsInterruptedStream(t *testing.T) {
	stream := "data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n"
	transport := streamingTestTransport(stream, "text/event-stream")
	credential, _ := domain.NewSecretValue([]byte("provider-secret-token"))
	defer credential.Destroy()
	request := providerRequest(credential)
	request.Streaming = true
	sink := &recordingStreamSink{}
	result, err := transport.Forward(t.Context(), request, sink)
	if !errors.Is(err, domain.ErrProviderStream) {
		t.Fatalf("Forward() error=%v", err)
	}
	if !result.ReachedProvider || !result.Streaming || !result.StreamStarted || result.StreamCompleted || result.UsageTrusted || result.UsageSource != "unavailable" || !strings.HasPrefix(stream, string(sink.body)) {
		t.Fatalf("result=%#v sink=%#v", result, sink)
	}
}

func TestTransportMapsSinkFailureWithoutLeakingRawError(t *testing.T) {
	stream := "data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n"
	transport := streamingTestTransport(stream, "text/event-stream")
	credential, _ := domain.NewSecretValue([]byte("provider-secret-token"))
	defer credential.Destroy()
	request := providerRequest(credential)
	request.Streaming = true
	sink := &recordingStreamSink{writeErr: errors.New("Authorization: Bearer must-not-leak")}
	result, err := transport.Forward(t.Context(), request, sink)
	if !errors.Is(err, domain.ErrProviderStream) || strings.Contains(err.Error(), "Bearer") || !result.StreamStarted {
		t.Fatalf("result=%#v error=%v", result, err)
	}
}

func TestTransportRejectsNonSSEStreamingResponseBeforeOpeningSink(t *testing.T) {
	transport := streamingTestTransport(`{"not":"sse"}`, "application/json")
	credential, _ := domain.NewSecretValue([]byte("provider-secret-token"))
	defer credential.Destroy()
	request := providerRequest(credential)
	request.Streaming = true
	sink := &recordingStreamSink{}
	_, err := transport.Forward(t.Context(), request, sink)
	if !errors.Is(err, domain.ErrProviderResponse) || sink.opened {
		t.Fatalf("opened=%t error=%v", sink.opened, err)
	}
}

func TestTransportMapsProviderSSEErrorWithoutReturningProviderText(t *testing.T) {
	stream := "event: error\n" +
		"data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"sk-must-not-leak\"}}\n\n"
	transport := streamingTestTransport(stream, "text/event-stream")
	credential, _ := domain.NewSecretValue([]byte("provider-secret-token"))
	defer credential.Destroy()
	request := providerRequest(credential)
	request.Protocol = domain.ProtocolAnthropic
	request.ProviderPath = "/v1/messages"
	request.Streaming = true
	sink := &recordingStreamSink{}
	result, err := transport.Forward(t.Context(), request, sink)
	if !errors.Is(err, domain.ErrProviderRejected) || strings.Contains(err.Error(), "sk-must-not-leak") ||
		strings.Contains(string(sink.body), "sk-must-not-leak") || !result.StreamStarted || !result.StreamCompleted {
		t.Fatalf("result=%#v sink=%#v error=%v", result, sink, err)
	}
}

func TestTransportRejectsCredentialSplitAcrossSemanticStreamDeltas(t *testing.T) {
	stream := "event: response.output_text.delta\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"provider-secret-\"}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"token\"}\n\n" +
		"event: response.completed\n" +
		"data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n"
	transport := streamingTestTransport(stream, "text/event-stream")
	credential, _ := domain.NewSecretValue([]byte("provider-secret-token"))
	defer credential.Destroy()
	request := providerRequest(credential)
	request.Streaming = true
	sink := &recordingStreamSink{}
	result, err := transport.Forward(t.Context(), request, sink)
	if !errors.Is(err, domain.ErrProviderStream) || strings.Contains(string(sink.body), "provider-secret-token") || !result.StreamStarted {
		t.Fatalf("result=%#v body=%q error=%v", result, sink.body, err)
	}
}

func streamingTestTransport(stream, contentType string) *Transport {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {contentType}},
			Body: io.NopCloser(strings.NewReader(stream)),
		}, nil
	})}
	return &Transport{client: client, maximumBodyBytes: maximumProviderResponseBytes}
}

type recordingStreamSink struct {
	opened   bool
	metadata domain.ProviderStreamMetadata
	body     []byte
	openErr  error
	writeErr error
}

func (sink *recordingStreamSink) Open(_ context.Context, metadata domain.ProviderStreamMetadata) error {
	sink.opened = true
	sink.metadata = metadata
	return sink.openErr
}

func (sink *recordingStreamSink) Write(_ context.Context, chunk []byte) error {
	if sink.writeErr != nil {
		return sink.writeErr
	}
	sink.body = append(sink.body, chunk...)
	return nil
}
