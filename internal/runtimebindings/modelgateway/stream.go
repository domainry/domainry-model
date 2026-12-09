package modelgateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
)

const (
	maximumSSELineBytes  = 1024 * 1024
	maximumSSEEventBytes = 2 * 1024 * 1024
)

func forwardProviderStream(
	ctx context.Context,
	body io.Reader,
	protocol domain.Protocol,
	sink handlers.ProviderStreamSink,
	result domain.ProviderResult,
	maximumBytes int64,
	startedAt time.Time,
) (domain.ProviderResult, error) {
	if ctx == nil || body == nil || sink == nil || maximumBytes <= 0 {
		return result, domain.ErrProviderStream
	}
	metadata := domain.ProviderStreamMetadata{
		HTTPStatus: result.HTTPStatus, Headers: cloneStreamHeaders(result.Headers), ProviderReference: result.ProviderReference,
	}
	if err := sink.Open(ctx, metadata); err != nil {
		return result, streamFailure(ctx, err)
	}
	result.StreamStarted = true
	reader := bufio.NewReaderSize(body, maximumSSELineBytes)
	inspection := streamInspection{protocol: protocol}
	var eventName string
	var eventData bytes.Buffer
	var eventRaw bytes.Buffer
	defer func() {
		clear(eventData.Bytes())
		clear(eventRaw.Bytes())
	}()
	var totalBytes int64
	firstOutputSeen := false
	for {
		line, readErr := reader.ReadSlice('\n')
		if errors.Is(readErr, bufio.ErrBufferFull) {
			return result, domain.ErrProviderStream
		}
		if len(line) > 0 {
			totalBytes += int64(len(line))
			if totalBytes > maximumBytes {
				return result, domain.ErrProviderStream
			}
			if eventRaw.Len()+len(line) > maximumSSEEventBytes {
				return result, domain.ErrProviderStream
			}
			eventRaw.Write(line)
			field, value, blank := parseSSELine(line)
			if blank {
				previousOutputEvents := inspection.outputEvents
				if err := inspection.observe(eventName, eventData.Bytes()); err != nil {
					return applyStreamInspection(result, inspection), err
				}
				chunk := append([]byte(nil), eventRaw.Bytes()...)
				err := sink.Write(ctx, chunk)
				clear(chunk)
				if err != nil {
					return result, streamFailure(ctx, err)
				}
				if !firstOutputSeen && inspection.outputEvents > previousOutputEvents {
					result.FirstTokenMillis = time.Since(startedAt).Milliseconds()
					firstOutputSeen = true
				}
				if inspection.completed {
					return applyStreamInspection(result, inspection), nil
				}
				clear(eventData.Bytes())
				clear(eventRaw.Bytes())
				eventName = ""
				eventData.Reset()
				eventRaw.Reset()
			} else {
				switch field {
				case "event":
					eventName = value
				case "data":
					if eventData.Len() > 0 {
						eventData.WriteByte('\n')
					}
					if eventData.Len()+len(value) > maximumSSEEventBytes {
						return result, domain.ErrProviderStream
					}
					eventData.WriteString(value)
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return result, domain.ErrProviderStream
			}
			return result, streamFailure(ctx, readErr)
		}
	}
}

func applyStreamInspection(result domain.ProviderResult, inspection streamInspection) domain.ProviderResult {
	result.StreamCompleted = inspection.completed
	result.InputTokens = inspection.inputTokens
	result.OutputTokens = inspection.outputTokens
	result.CacheReadTokens = inspection.cacheReadTokens
	result.CacheCreationTokens = inspection.cacheCreationTokens
	result.UsageTrusted = inspection.usageTrusted
	if inspection.usageTrusted {
		result.UsageSource = "provider_response"
	}
	return result
}

func streamFailure(ctx context.Context, cause error) error {
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(cause, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(cause, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return domain.ErrProviderStream
}

func parseSSELine(line []byte) (string, string, bool) {
	line = bytes.TrimSuffix(line, []byte{'\n'})
	line = bytes.TrimSuffix(line, []byte{'\r'})
	if len(line) == 0 {
		return "", "", true
	}
	if line[0] == ':' {
		return "", "", false
	}
	name, value, found := strings.Cut(string(line), ":")
	if !found {
		return name, "", false
	}
	value = strings.TrimPrefix(value, " ")
	return name, value, false
}

func cloneStreamHeaders(headers map[string][]string) map[string][]string {
	cloned := make(map[string][]string, len(headers))
	for name, values := range headers {
		cloned[name] = append([]string(nil), values...)
	}
	return cloned
}

type streamInspection struct {
	protocol            domain.Protocol
	completed           bool
	usageTrusted        bool
	inputSeen           bool
	outputSeen          bool
	outputEvents        int64
	inputTokens         int64
	outputTokens        int64
	cacheReadTokens     int64
	cacheCreationTokens int64
}

func (inspection *streamInspection) observe(eventName string, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	switch inspection.protocol {
	case domain.ProtocolOpenAIResponses:
		return inspection.observeResponses(eventName, data)
	case domain.ProtocolOpenAIChat:
		return inspection.observeChat(data)
	case domain.ProtocolAnthropic:
		return inspection.observeAnthropic(eventName, data)
	default:
		return domain.ErrProviderResponse
	}
}

func (inspection *streamInspection) observeResponses(eventName string, data []byte) error {
	fields, err := topLevelFields(data)
	if err != nil {
		return domain.ErrProviderResponse
	}
	eventType, ok := requiredString(fields, "type")
	if !ok || eventName != "" && eventName != eventType {
		return domain.ErrProviderResponse
	}
	switch eventType {
	case "response.completed":
		inspection.captureUsage(domain.ProtocolOpenAIResponses, fields["response"])
		inspection.completed = true
		return nil
	case "response.failed", "response.incomplete":
		inspection.captureUsage(domain.ProtocolOpenAIResponses, fields["response"])
		inspection.completed = true
		return domain.ErrProviderRejected
	case "error":
		inspection.completed = true
		return domain.ErrProviderRejected
	default:
		if strings.HasSuffix(eventType, ".delta") {
			inspection.outputEvents++
		}
		return nil
	}
}

func (inspection *streamInspection) observeChat(data []byte) error {
	if string(data) == "[DONE]" {
		inspection.completed = true
		return nil
	}
	fields, err := topLevelFields(data)
	if err != nil {
		return domain.ErrProviderResponse
	}
	if raw, present := fields["error"]; present && string(raw) != "null" {
		inspection.completed = true
		return domain.ErrProviderRejected
	}
	var choices []json.RawMessage
	if raw, present := fields["choices"]; present && json.Unmarshal(raw, &choices) == nil && len(choices) > 0 {
		inspection.outputEvents++
	}
	inspection.captureUsage(domain.ProtocolOpenAIChat, data)
	return nil
}

func (inspection *streamInspection) observeAnthropic(eventName string, data []byte) error {
	fields, err := topLevelFields(data)
	if err != nil {
		return domain.ErrProviderResponse
	}
	eventType, ok := requiredString(fields, "type")
	if !ok || eventName != "" && eventName != eventType {
		return domain.ErrProviderResponse
	}
	switch eventType {
	case "message_start":
		message, err := topLevelFields(fields["message"])
		if err != nil {
			return domain.ErrProviderResponse
		}
		return inspection.captureAnthropicUsage(message["usage"], true)
	case "message_delta":
		return inspection.captureAnthropicUsage(fields["usage"], false)
	case "message_stop":
		inspection.completed = true
		inspection.usageTrusted = inspection.inputSeen && inspection.outputSeen
		return nil
	case "error":
		inspection.completed = true
		return domain.ErrProviderRejected
	default:
		if eventType == "content_block_delta" {
			inspection.outputEvents++
		}
		return nil
	}
}

func (inspection *streamInspection) captureUsage(protocol domain.Protocol, body []byte) {
	input, output, cacheRead, cacheCreation, trusted := inspectProviderUsage(protocol, body)
	if !trusted {
		return
	}
	inspection.inputTokens = input
	inspection.outputTokens = output
	inspection.cacheReadTokens = cacheRead
	inspection.cacheCreationTokens = cacheCreation
	inspection.usageTrusted = true
}

func (inspection *streamInspection) captureAnthropicUsage(raw json.RawMessage, initial bool) error {
	fields, err := topLevelFields(raw)
	if err != nil {
		return domain.ErrProviderResponse
	}
	if initial {
		input, inputOK := nonNegativeInteger(fields["input_tokens"])
		output, outputOK := nonNegativeInteger(fields["output_tokens"])
		cacheRead, readOK := optionalNonNegativeInteger(fields, "cache_read_input_tokens")
		cacheCreation, creationOK := optionalNonNegativeInteger(fields, "cache_creation_input_tokens")
		if !inputOK || !outputOK || !readOK || !creationOK {
			return domain.ErrProviderResponse
		}
		inspection.inputTokens = input
		inspection.outputTokens = output
		inspection.cacheReadTokens = cacheRead
		inspection.cacheCreationTokens = cacheCreation
		inspection.inputSeen = true
		inspection.outputSeen = true
		return nil
	}
	output, ok := nonNegativeInteger(fields["output_tokens"])
	if !ok {
		return domain.ErrProviderResponse
	}
	inspection.outputTokens = output
	inspection.outputSeen = true
	return nil
}

func requiredString(fields map[string]json.RawMessage, name string) (string, bool) {
	var value string
	if json.Unmarshal(fields[name], &value) != nil || strings.TrimSpace(value) == "" {
		return "", false
	}
	return value, true
}
