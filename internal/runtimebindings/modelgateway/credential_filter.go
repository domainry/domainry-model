package modelgateway

import (
	"bytes"
	"context"
	"encoding/json"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
)

type credentialFilteringSink struct {
	downstream handlers.ProviderStreamSink
	pattern    []byte
	pending    []byte
	semantic   []byte
	protocol   domain.Protocol
	opened     bool
}

func newCredentialFilteringSink(secret *domain.SecretValue, downstream handlers.ProviderStreamSink, protocol domain.Protocol) (*credentialFilteringSink, error) {
	if secret == nil || downstream == nil || !protocol.Valid() {
		return nil, domain.ErrCredentialUnavailable
	}
	filter := &credentialFilteringSink{downstream: downstream, protocol: protocol}
	if err := secret.WithBytes(func(value []byte) error {
		if len(value) < minimumCredentialBytes || len(value) > maximumCredentialBytes {
			return domain.ErrCredentialUnavailable
		}
		filter.pattern = append([]byte(nil), value...)
		return nil
	}); err != nil {
		filter.Destroy()
		return nil, domain.ErrCredentialUnavailable
	}
	return filter, nil
}

func (filter *credentialFilteringSink) Open(ctx context.Context, metadata domain.ProviderStreamMetadata) error {
	if filter == nil || filter.downstream == nil || filter.opened {
		return domain.ErrProviderStream
	}
	if err := filter.downstream.Open(ctx, metadata); err != nil {
		return domain.ErrProviderStream
	}
	filter.opened = true
	return nil
}

func (filter *credentialFilteringSink) Write(ctx context.Context, chunk []byte) error {
	if filter == nil || !filter.opened || len(filter.pattern) == 0 || len(chunk) == 0 {
		return domain.ErrProviderStream
	}
	fragments, err := streamOutputFragments(filter.protocol, chunk)
	if err != nil {
		return domain.ErrProviderStream
	}
	for _, fragment := range fragments {
		if !filter.scanSemanticFragment(fragment) {
			clearFragments(fragments)
			return domain.ErrProviderStream
		}
	}
	clearFragments(fragments)
	combined := make([]byte, 0, len(filter.pending)+len(chunk))
	combined = append(combined, filter.pending...)
	combined = append(combined, chunk...)
	clear(filter.pending)
	filter.pending = filter.pending[:0]
	if bytes.Contains(combined, filter.pattern) {
		clear(combined)
		return domain.ErrProviderStream
	}
	retained := len(filter.pattern) - 1
	if retained > len(combined) {
		retained = len(combined)
	}
	forwarded := len(combined) - retained
	if forwarded > 0 {
		if err := filter.downstream.Write(ctx, combined[:forwarded]); err != nil {
			clear(combined)
			return domain.ErrProviderStream
		}
	}
	filter.pending = append(filter.pending, combined[forwarded:]...)
	clear(combined)
	return nil
}

func (filter *credentialFilteringSink) Flush(ctx context.Context) error {
	if filter == nil || !filter.opened || len(filter.pattern) == 0 {
		return domain.ErrProviderStream
	}
	if len(filter.pending) == 0 {
		return nil
	}
	if bytes.Contains(filter.pending, filter.pattern) {
		clear(filter.pending)
		filter.pending = filter.pending[:0]
		return domain.ErrProviderStream
	}
	err := filter.downstream.Write(ctx, filter.pending)
	clear(filter.pending)
	filter.pending = filter.pending[:0]
	if err != nil {
		return domain.ErrProviderStream
	}
	return nil
}

func (filter *credentialFilteringSink) Destroy() {
	if filter == nil {
		return
	}
	clear(filter.pattern)
	clear(filter.pending)
	clear(filter.semantic)
	filter.pattern = nil
	filter.pending = nil
	filter.semantic = nil
}

func (filter *credentialFilteringSink) scanSemanticFragment(fragment []byte) bool {
	combined := make([]byte, 0, len(filter.semantic)+len(fragment))
	combined = append(combined, filter.semantic...)
	combined = append(combined, fragment...)
	clear(filter.semantic)
	filter.semantic = filter.semantic[:0]
	if bytes.Contains(combined, filter.pattern) {
		clear(combined)
		return false
	}
	retained := len(filter.pattern) - 1
	if retained > len(combined) {
		retained = len(combined)
	}
	filter.semantic = append(filter.semantic, combined[len(combined)-retained:]...)
	clear(combined)
	return true
}

func streamOutputFragments(protocol domain.Protocol, event []byte) ([][]byte, error) {
	data := sseEventData(event)
	defer clear(data)
	if len(data) == 0 || bytes.Equal(data, []byte("[DONE]")) {
		return nil, nil
	}
	fields, err := topLevelFields(data)
	if err != nil {
		return nil, domain.ErrProviderStream
	}
	switch protocol {
	case domain.ProtocolOpenAIResponses:
		return stringFragments(fields, "delta"), nil
	case domain.ProtocolOpenAIChat:
		var choices []json.RawMessage
		if raw, present := fields["choices"]; !present || json.Unmarshal(raw, &choices) != nil {
			return nil, nil
		}
		var fragments [][]byte
		for _, choice := range choices {
			choiceFields, fieldErr := topLevelFields(choice)
			if fieldErr != nil {
				clearFragments(fragments)
				return nil, domain.ErrProviderStream
			}
			deltaFields, fieldErr := topLevelFields(choiceFields["delta"])
			if fieldErr != nil {
				continue
			}
			fragments = append(fragments, stringFragments(deltaFields, "content", "refusal")...)
			fragments = append(fragments, toolArgumentFragments(deltaFields["tool_calls"])...)
		}
		return fragments, nil
	case domain.ProtocolAnthropic:
		deltaFields, fieldErr := topLevelFields(fields["delta"])
		if fieldErr != nil {
			return nil, nil
		}
		return stringFragments(deltaFields, "text", "partial_json"), nil
	default:
		return nil, domain.ErrProviderStream
	}
}

func sseEventData(event []byte) []byte {
	var result []byte
	for _, line := range bytes.Split(event, []byte{'\n'}) {
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		value := bytes.TrimPrefix(line, []byte("data:"))
		value = bytes.TrimPrefix(value, []byte{' '})
		if len(result) > 0 {
			result = append(result, '\n')
		}
		result = append(result, value...)
	}
	return result
}

func stringFragments(fields map[string]json.RawMessage, names ...string) [][]byte {
	fragments := make([][]byte, 0, len(names))
	for _, name := range names {
		var value string
		if json.Unmarshal(fields[name], &value) == nil && value != "" {
			fragments = append(fragments, []byte(value))
		}
	}
	return fragments
}

func toolArgumentFragments(raw json.RawMessage) [][]byte {
	var calls []json.RawMessage
	if json.Unmarshal(raw, &calls) != nil {
		return nil
	}
	var fragments [][]byte
	for _, call := range calls {
		fields, err := topLevelFields(call)
		if err != nil {
			continue
		}
		functionFields, err := topLevelFields(fields["function"])
		if err != nil {
			continue
		}
		fragments = append(fragments, stringFragments(functionFields, "arguments")...)
	}
	return fragments
}

func clearFragments(values [][]byte) {
	for _, value := range values {
		clear(value)
	}
}

func credentialAppears(secret *domain.SecretValue, value []byte) (bool, error) {
	if secret == nil {
		return false, domain.ErrCredentialUnavailable
	}
	leaked := false
	err := secret.WithBytes(func(credential []byte) error {
		if len(credential) < minimumCredentialBytes || len(credential) > maximumCredentialBytes {
			return domain.ErrCredentialUnavailable
		}
		leaked = len(value) > 0 && bytes.Contains(value, credential)
		return nil
	})
	if err != nil {
		return false, domain.ErrCredentialUnavailable
	}
	return leaked, nil
}
