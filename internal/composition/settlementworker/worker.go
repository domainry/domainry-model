package settlementworker

import (
	"context"
	"errors"
	"log/slog"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
)

type Config struct {
	Dispatch     handlers.SettlementDispatchConfig
	PollInterval time.Duration
	ErrorBackoff time.Duration
}

func (config Config) Validate() error {
	if config.Dispatch.Validate() != nil || config.PollInterval <= 0 || config.PollInterval > time.Minute ||
		config.ErrorBackoff < config.PollInterval || config.ErrorBackoff > 5*time.Minute {
		return domain.ErrInvalidRequest
	}
	return nil
}

type Worker struct {
	dispatch dispatchFunction
	wait     waitFunction
	config   Config
}

type dispatchFunction func(context.Context) (handlers.SettlementDispatchResult, error)

type waitFunction func(context.Context, time.Duration) error

func New(
	queue handlers.SettlementQueue,
	settler handlers.UsageSettler,
	clock handlers.Clock,
	config Config,
) (*Worker, error) {
	if queue == nil || settler == nil || clock == nil || config.Validate() != nil {
		return nil, domain.ErrInvalidRequest
	}
	return &Worker{
		dispatch: func(ctx context.Context) (handlers.SettlementDispatchResult, error) {
			return handlers.DispatchSettlements(ctx, queue, settler, clock, config.Dispatch)
		},
		wait:   waitFor,
		config: config,
	}, nil
}

func (worker *Worker) Run(ctx context.Context) error {
	if worker == nil || ctx == nil || worker.dispatch == nil || worker.wait == nil || worker.config.Validate() != nil {
		return domain.ErrInvalidRequest
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		result, err := worker.dispatch(ctx)
		if ctx.Err() != nil {
			return nil
		}
		delay := worker.config.PollInterval
		if err != nil {
			slog.Error("usage settlement dispatch failed")
			delay = worker.config.ErrorBackoff
		} else if result.Claimed == worker.config.Dispatch.Limit {
			continue
		}
		if err := worker.wait(ctx, delay); err != nil {
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		}
	}
}

func waitFor(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
