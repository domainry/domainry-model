package modelgateway

import (
	"context"
	"errors"
	"strings"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
)

type SettlementQueue interface {
	ClaimSettlements(context.Context, string, time.Time, time.Duration, int) ([]domain.SettlementEnvelope, error)
	MarkSettlementSettled(context.Context, string, string, string, time.Time) error
	MarkSettlementRetry(context.Context, string, string, string, string, time.Time, time.Time) error
	MarkSettlementFailed(context.Context, string, string, string, string, time.Time) error
}

type UsageSettler interface {
	Settle(context.Context, domain.SettlementEvidence) error
}

type ClassifiedSettlementError interface {
	error
	SettlementErrorClass() string
	Retryable() bool
}

type SettlementDispatchConfig struct {
	WorkerID      string
	Lease         time.Duration
	Limit         int
	RetryBase     time.Duration
	MaxRetryDelay time.Duration
}

type SettlementDispatchResult struct {
	Claimed int
	Settled int
	Retried int
	Failed  int
}

func (config SettlementDispatchConfig) Validate() error {
	if !stableErrorClass(config.WorkerID) || config.Lease <= 0 || config.Lease > 5*time.Minute ||
		config.Limit <= 0 || config.Limit > 100 || config.RetryBase <= 0 ||
		config.MaxRetryDelay < config.RetryBase || config.MaxRetryDelay > 24*time.Hour {
		return domain.ErrInvalidRequest
	}
	return nil
}

func DispatchSettlements(
	ctx context.Context,
	queue SettlementQueue,
	settler UsageSettler,
	clock Clock,
	config SettlementDispatchConfig,
) (SettlementDispatchResult, error) {
	if ctx == nil || queue == nil || settler == nil || clock == nil || config.Validate() != nil {
		return SettlementDispatchResult{}, domain.ErrInvalidRequest
	}
	now := clock.Now().UTC()
	if now.IsZero() {
		return SettlementDispatchResult{}, domain.ErrInvalidRequest
	}
	envelopes, err := queue.ClaimSettlements(ctx, config.WorkerID, now, config.Lease, config.Limit)
	if err != nil {
		return SettlementDispatchResult{}, err
	}
	result := SettlementDispatchResult{Claimed: len(envelopes)}
	for _, envelope := range envelopes {
		evidence, evidenceErr := envelope.Evidence()
		if evidenceErr != nil {
			if err := queue.MarkSettlementFailed(ctx, envelope.Attempt.TenantID, envelope.Attempt.RequestID, config.WorkerID, "invalid_settlement_envelope", now); err != nil {
				return result, err
			}
			result.Failed++
			continue
		}
		settleErr := settler.Settle(ctx, evidence)
		if settleErr == nil {
			if err := queue.MarkSettlementSettled(ctx, evidence.TenantID, evidence.RequestID, config.WorkerID, now); err != nil {
				return result, err
			}
			result.Settled++
			continue
		}
		errorClass, retryable := classifySettlementError(settleErr)
		if retryable {
			availableAt := now.Add(retryDelay(config, envelope.DeliveryAttempt))
			if err := queue.MarkSettlementRetry(ctx, evidence.TenantID, evidence.RequestID, config.WorkerID, errorClass, availableAt, now); err != nil {
				return result, err
			}
			result.Retried++
			continue
		}
		if err := queue.MarkSettlementFailed(ctx, evidence.TenantID, evidence.RequestID, config.WorkerID, errorClass, now); err != nil {
			return result, err
		}
		result.Failed++
	}
	return result, nil
}

func classifySettlementError(err error) (string, bool) {
	var classified ClassifiedSettlementError
	if !errors.As(err, &classified) {
		return "usage_unavailable", true
	}
	errorClass := strings.TrimSpace(classified.SettlementErrorClass())
	if !stableErrorClass(errorClass) {
		errorClass = "usage_unavailable"
	}
	return errorClass, classified.Retryable()
}

func stableErrorClass(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func retryDelay(config SettlementDispatchConfig, attempt int64) time.Duration {
	shift := attempt - 1
	if shift < 0 {
		shift = 0
	}
	if shift > 10 {
		shift = 10
	}
	delay := config.RetryBase * time.Duration(1<<shift)
	if delay > config.MaxRetryDelay {
		return config.MaxRetryDelay
	}
	return delay
}
