package modelgateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"

	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
)

const maximumEncodedCursorBytes = 1024

type opaqueCursor struct {
	Version            int    `json:"v"`
	Kind               string `json:"k"`
	ConnectionKey      string `json:"connection_key,omitempty"`
	ConnectionRevision string `json:"connection_revision,omitempty"`
	PricingRevision    string `json:"pricing_revision,omitempty"`
	RouteKey           string `json:"route_key,omitempty"`
}

func encodeConnectionCursor(value *handlers.ConnectionRevisionCursor) (string, error) {
	if value == nil {
		return "", nil
	}
	return encodeCursor(opaqueCursor{Version: 1, Kind: "connection", ConnectionKey: value.ConnectionKey, ConnectionRevision: value.ConnectionRevision})
}

func encodePricingCursor(value *handlers.PricingRevisionCursor) (string, error) {
	if value == nil {
		return "", nil
	}
	return encodeCursor(opaqueCursor{Version: 1, Kind: "pricing", PricingRevision: value.PricingRevision})
}

func encodeRouteCursor(value *handlers.RouteCursor) (string, error) {
	if value == nil {
		return "", nil
	}
	return encodeCursor(opaqueCursor{Version: 1, Kind: "route", RouteKey: value.RouteKey})
}

func encodeCursor(value opaqueCursor) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	if len(encoded) > maximumEncodedCursorBytes {
		return "", errors.New("cursor exceeds maximum size")
	}
	return encoded, nil
}

func decodeConnectionCursor(value string) (*handlers.ConnectionRevisionCursor, error) {
	if value == "" {
		return nil, nil
	}
	cursor, err := decodeCursor(value, "connection")
	if err != nil || cursor.ConnectionKey == "" || cursor.ConnectionRevision == "" || cursor.PricingRevision != "" || cursor.RouteKey != "" {
		return nil, errors.New("connection cursor is invalid")
	}
	return &handlers.ConnectionRevisionCursor{ConnectionKey: cursor.ConnectionKey, ConnectionRevision: cursor.ConnectionRevision}, nil
}

func decodePricingCursor(value string) (*handlers.PricingRevisionCursor, error) {
	if value == "" {
		return nil, nil
	}
	cursor, err := decodeCursor(value, "pricing")
	if err != nil || cursor.PricingRevision == "" || cursor.ConnectionKey != "" || cursor.ConnectionRevision != "" || cursor.RouteKey != "" {
		return nil, errors.New("pricing cursor is invalid")
	}
	return &handlers.PricingRevisionCursor{PricingRevision: cursor.PricingRevision}, nil
}

func decodeRouteCursor(value string) (*handlers.RouteCursor, error) {
	if value == "" {
		return nil, nil
	}
	cursor, err := decodeCursor(value, "route")
	if err != nil || cursor.RouteKey == "" || cursor.ConnectionKey != "" || cursor.ConnectionRevision != "" || cursor.PricingRevision != "" {
		return nil, errors.New("route cursor is invalid")
	}
	return &handlers.RouteCursor{RouteKey: cursor.RouteKey}, nil
}

func decodeCursor(value, kind string) (opaqueCursor, error) {
	if len(value) == 0 || len(value) > maximumEncodedCursorBytes {
		return opaqueCursor{}, errors.New("cursor size is invalid")
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) == 0 || len(raw) > maximumEncodedCursorBytes {
		return opaqueCursor{}, errors.New("cursor encoding is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var cursor opaqueCursor
	if err := decoder.Decode(&cursor); err != nil {
		return opaqueCursor{}, errors.New("cursor payload is invalid")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return opaqueCursor{}, errors.New("cursor payload is ambiguous")
	}
	if cursor.Version != 1 || cursor.Kind != kind {
		return opaqueCursor{}, errors.New("cursor contract is invalid")
	}
	return cursor, nil
}
