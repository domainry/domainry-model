package serviceauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Operation string

const (
	OperationRead    Operation = "read"
	OperationWrite   Operation = "write"
	OperationResolve Operation = "resolve"
)

type Principal struct {
	CallerID string
}

type Registry struct {
	callers []caller
}

type caller struct {
	id         string
	tokenHash  [32]byte
	operations map[Operation]bool
}

type fileContract struct {
	Version int          `json:"version"`
	Callers []fileCaller `json:"callers"`
}

type fileCaller struct {
	CallerID   string      `json:"caller_id"`
	TokenFile  string      `json:"token_file"`
	Operations []Operation `json:"operations"`
}

func Load(path string) (*Registry, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("service callers file is required")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var configured fileContract
	if err := json.Unmarshal(content, &configured); err != nil || configured.Version != 1 || len(configured.Callers) == 0 {
		return nil, errors.New("service callers file is invalid")
	}
	registry := &Registry{callers: make([]caller, 0, len(configured.Callers))}
	seen := map[string]bool{}
	for _, input := range configured.Callers {
		id := strings.TrimSpace(input.CallerID)
		if id == "" || seen[id] || len(input.Operations) == 0 {
			return nil, fmt.Errorf("service caller %q is invalid", id)
		}
		tokenPath := strings.TrimSpace(input.TokenFile)
		if !filepath.IsAbs(tokenPath) {
			tokenPath = filepath.Join(filepath.Dir(path), tokenPath)
		}
		value, err := os.ReadFile(tokenPath)
		if err != nil {
			return nil, fmt.Errorf("read token for caller %s: %w", id, err)
		}
		information, err := os.Stat(tokenPath)
		if err != nil || information.Mode().Perm()&0o037 != 0 {
			return nil, fmt.Errorf("service caller %s token file permissions are invalid", id)
		}
		token := strings.TrimSpace(string(value))
		if len(token) < 32 {
			return nil, fmt.Errorf("service caller %s token is too short", id)
		}
		operations := map[Operation]bool{}
		for _, operation := range input.Operations {
			switch operation {
			case OperationRead, OperationWrite, OperationResolve:
				operations[operation] = true
			default:
				return nil, fmt.Errorf("service caller %s operation %q is invalid", id, operation)
			}
		}
		registry.callers = append(registry.callers, caller{id: id, tokenHash: sha256.Sum256([]byte(token)), operations: operations})
		seen[id] = true
	}
	return registry, nil
}

func (r *Registry) Authenticate(token string, operation Operation) (Principal, bool) {
	presented := sha256.Sum256([]byte(strings.TrimSpace(token)))
	for _, candidate := range r.callers {
		if candidate.operations[operation] && subtle.ConstantTimeCompare(presented[:], candidate.tokenHash[:]) == 1 {
			return Principal{CallerID: candidate.id}, true
		}
	}
	return Principal{}, false
}
